package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
	"github.com/docker/go-connections/nat"
)

type TaskType string

type Task struct {
	ID string `json:"id"`
}

type StartRequest struct {
	Username string `json:"username"`
	Lab      string `json:"lab"`
}

type Config struct {
	ListenAddr string
	Image      string
	APIURL     string
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func loadConfig() *Config {
	cfg := &Config{
		ListenAddr: getEnv("LISTEN_ADDR", ":8080"),
		Image:      getEnv("DOCKER_IMAGE", "mmmmaxonchik/command_line:execution"),
		APIURL:     getEnv("API_URL", "http://localhost:8080"),
	}
	return cfg
}

type Backend struct {
	cli *client.Client
	cfg *Config
}

type ContainerCredentials struct {
	Username string
	Password string
	Port     int
}

func NewBackend(ctx context.Context, cfg *Config) (*Backend, error) {
	cli, err := client.NewClientWithOpts(
		client.FromEnv,
		client.WithAPIVersionNegotiation(),
	)
	if err != nil {
		return nil, err
	}
	return &Backend{
		cli: cli,
		cfg: cfg,
	}, nil
}

func (b *Backend) checkLabExists(username, labName string) error {
	client := &http.Client{Timeout: 30 * time.Second}

	parsedURL, err := url.Parse(b.cfg.APIURL)
	if err != nil {
		return fmt.Errorf("Invalid API URL: %w", err)
	}

	startURL := fmt.Sprintf("%s://%s/api/start", parsedURL.Scheme, parsedURL.Host)
	if parsedURL.Path != "" {
		startURL = fmt.Sprintf("%s://%s%s/api/start", parsedURL.Scheme, parsedURL.Host, parsedURL.Path)
	}

	startReq := StartRequest{
		Username: username,
		Lab:      labName,
	}

	jsonData, err := json.Marshal(startReq)
	if err != nil {
		return fmt.Errorf("Error creating request: %w", err)
	}

	req, err := http.NewRequest("GET", startURL, bytes.NewReader(jsonData))
	if err != nil {
		return fmt.Errorf("Error creating request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") {
			return fmt.Errorf("Failed to connect to server. Check:\n• Server availability\n• Network settings\n• API URL: %s", b.cfg.APIURL)
		}
		if strings.Contains(err.Error(), "timeout") {
			return fmt.Errorf("Server response timeout exceeded")
		}
		return fmt.Errorf("Connection error: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusNotFound:
		return fmt.Errorf("User '%s' or lab '%s' not found", username, labName)
	case http.StatusBadRequest:
		return fmt.Errorf("Invalid request")
	case http.StatusInternalServerError:
		return fmt.Errorf("Internal server error")
	case http.StatusServiceUnavailable:
		return fmt.Errorf("Service unavailable")
	default:
		return fmt.Errorf("Server error (code %d)", resp.StatusCode)
	}
}

func (b *Backend) userExists(username, labName string) bool {
	if err := b.checkLabExists(username, labName); err != nil {
		log.Printf("Lab check failed for user %s, lab %s: %v", username, labName, err)
		return false
	}
	return true
}

func (b *Backend) ensureImage(ctx context.Context) error {
	_, _, err := b.cli.ImageInspectWithRaw(ctx, b.cfg.Image)
	if err != nil {
		if client.IsErrNotFound(err) {
			return fmt.Errorf("image %s not found locally", b.cfg.Image)
		}
		return err
	}
	return nil
}

type connectRequest struct {
	Username   string `json:"username"`
	Lab        string `json:"lab"`
	TimeToLive int    `json:"time_to_live"`
}

type connectResponse struct {
	ID         string `json:"id"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	TimeToLive int    `json:"time_to_live"`
}

type destroyRequest struct {
	ID string `json:"id"`
}

func generatePassword(length int) (string, error) {
	if length < 8 {
		length = 12
	}

	const (
		lowercase = "abcdefghijklmnopqrstuvwxyz"
		uppercase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
		digits    = "0123456789"
		special   = "!@#$%^&*"
	)

	bytes := make([]byte, length)

	bytes[0] = lowercase[randInt(len(lowercase))]
	bytes[1] = uppercase[randInt(len(uppercase))]
	bytes[2] = digits[randInt(len(digits))]
	bytes[3] = special[randInt(len(special))]

	allChars := lowercase + uppercase + digits + special
	for i := 4; i < length; i++ {
		bytes[i] = allChars[randInt(len(allChars))]
	}

	for i := len(bytes) - 1; i > 0; i-- {
		j := randInt(i + 1)
		bytes[i], bytes[j] = bytes[j], bytes[i]
	}

	return string(bytes), nil
}

func randInt(max int) int {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return 0
	}
	var num uint64
	for i := 0; i < 8; i++ {
		num = num<<8 | uint64(b[i])
	}
	return int(num % uint64(max))
}

func (b *Backend) extractPasswordFromCmd(ctx context.Context, containerID string) (string, error) {
	containerInfo, err := b.cli.ContainerInspect(ctx, containerID)
	if err != nil {
		return "", err
	}

	cmdLine := strings.Join(containerInfo.Config.Cmd, " ")

	re := regexp.MustCompile(`\$password\s*=\s*"([^"]+)"`)
	matches := re.FindStringSubmatch(cmdLine)
	if len(matches) > 1 {
		return matches[1], nil
	}

	re = regexp.MustCompile(`-Password\s+([^\s]+)`)
	matches = re.FindStringSubmatch(cmdLine)
	if len(matches) > 1 {
		return matches[1], nil
	}

	return "", fmt.Errorf("password not found in container command")
}

func (b *Backend) getCredentialsFromContainer(ctx context.Context, containerID string, originalUsername string) (*ContainerCredentials, error) {
	containerInfo, err := b.cli.ContainerInspect(ctx, containerID)
	if err != nil {
		return nil, err
	}

	var port int
	for _, binding := range containerInfo.NetworkSettings.Ports["22/tcp"] {
		if p, err := strconv.Atoi(binding.HostPort); err == nil {
			port = p
			break
		}
	}

	password, err := b.extractPasswordFromCmd(ctx, containerID)
	if err != nil {
		return nil, err
	}

	return &ContainerCredentials{
		Username: originalUsername,
		Password: password,
		Port:     port,
	}, nil
}

func getStartCommand(username, password string, timeToLive int) []string {
	cmdEnv := os.Getenv("CONTAINER_START_CMD")
	if cmdEnv != "" {
		return []string{"cmd.exe", "/C", cmdEnv}
	}

	defaultCmd := fmt.Sprintf(`
		$userName = '%s';
		$password = '%s';
		$securePassword = ConvertTo-SecureString -String $password -AsPlainText -Force;
		New-LocalUser -Name $userName -Password $securePassword -FullName "SSH User";
		Add-LocalGroupMember -Group "Administrators" -Member $userName;
		Start-Service sshd;
		Start-Sleep -Seconds %d;
	`, username, password, timeToLive)

	return []string{
		"powershell.exe",
		"-Command",
		defaultCmd,
	}
}

func generateContainerName(username, labName string, timeToLive int) string {
	cleanLab := regexp.MustCompile(`[^a-zA-Z0-9-_]`).ReplaceAllString(labName, "_")
	cleanUsername := regexp.MustCompile(`[^a-zA-Z0-9-_]`).ReplaceAllString(username, "_")
	return fmt.Sprintf("%s-%s-%d", cleanUsername, cleanLab, timeToLive)
}

func (b *Backend) findContainerByName(ctx context.Context, name string) (*types.Container, error) {
	args := filters.NewArgs(filters.Arg("name", name))
	containers, err := b.cli.ContainerList(ctx, container.ListOptions{
		All:     true,
		Filters: args,
	})
	if err != nil {
		return nil, err
	}
	if len(containers) == 0 {
		return nil, nil
	}
	return &containers[0], nil
}

func getPublishedPortForSSH(c *types.Container) (int, bool) {
	for _, p := range c.Ports {
		if p.PrivatePort == 22 && p.Type == "tcp" && p.PublicPort != 0 {
			return int(p.PublicPort), true
		}
	}
	return 0, false
}

func (b *Backend) handleConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	var req connectRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.Username == "" {
		http.Error(w, "username required", http.StatusBadRequest)
		return
	}
	if req.Lab == "" {
		http.Error(w, "lab name required", http.StatusBadRequest)
		return
	}

	if req.TimeToLive <= 0 {
		req.TimeToLive = 3600
	}

	if !b.userExists(req.Username, req.Lab) {
		http.Error(w, "user or lab not found", http.StatusNotFound)
		return
	}

	containerName := generateContainerName(req.Username, req.Lab, req.TimeToLive)

	existing, err := b.findContainerByName(ctx, containerName)
	if err != nil {
		http.Error(w, "docker list error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if existing != nil {
		if port, ok := getPublishedPortForSSH(existing); ok {

			creds, err := b.getCredentialsFromContainer(ctx, existing.ID, req.Username)
			if err != nil {
				http.Error(w, "failed to get credentials from container: "+err.Error(), http.StatusInternalServerError)
				return
			}

			writeJSON(w, http.StatusOK, connectResponse{
				ID:         existing.ID,
				Port:       port,
				Username:   creds.Username,
				Password:   creds.Password,
				TimeToLive: req.TimeToLive,
			})
			return
		}
		http.Error(w, "existing container has no published SSH port", http.StatusInternalServerError)
		return
	}

	if err := b.ensureImage(ctx); err != nil {
		http.Error(w, "image pull error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	password, err := generatePassword(12)
	if err != nil {
		http.Error(w, "password generation error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	sshPort, _ := nat.NewPort("tcp", "22")
	exposedPorts := nat.PortSet{
		sshPort: struct{}{},
	}

	portBindings := nat.PortMap{
		sshPort: []nat.PortBinding{
			{
				HostIP:   "0.0.0.0",
				HostPort: "",
			},
		},
	}

	cmd := getStartCommand(req.Username, password, req.TimeToLive)

	config := &container.Config{
		Image:        b.cfg.Image,
		ExposedPorts: exposedPorts,
		Cmd:          cmd,
		Labels: map[string]string{
			"user":       req.Username,
			"lab":        req.Lab,
			"timeToLive": strconv.Itoa(req.TimeToLive),
		},
	}

	hostCfg := &container.HostConfig{
		PortBindings: portBindings,
		AutoRemove:   true,
	}

	resp, err := b.cli.ContainerCreate(ctx, config, hostCfg, nil, nil, containerName)
	if err != nil {
		http.Error(w, "container create error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	if err := b.cli.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		http.Error(w, "container start error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	inspect, err := b.cli.ContainerInspect(ctx, resp.ID)
	if err != nil {
		http.Error(w, "container inspect error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	bindings, ok := inspect.NetworkSettings.Ports[sshPort]
	if !ok || len(bindings) == 0 {
		http.Error(w, "no SSH port bindings found", http.StatusInternalServerError)
		return
	}

	hostPortStr := bindings[0].HostPort
	hostPort, err := strconv.Atoi(hostPortStr)
	if err != nil {
		http.Error(w, "invalid host port: "+err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusOK, connectResponse{
		ID:         resp.ID,
		Port:       hostPort,
		Username:   req.Username,
		Password:   password,
		TimeToLive: req.TimeToLive,
	})
}

func (b *Backend) handleDestroy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	var req destroyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}
	if req.ID == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}

	if err := b.cli.ContainerRemove(ctx, req.ID, container.RemoveOptions{
		Force: true,
	}); err != nil {
		http.Error(w, "remove error: "+err.Error(), http.StatusInternalServerError)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	ctx := context.Background()
	cfg := loadConfig()
	b, err := NewBackend(ctx, cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer b.cli.Close()

	r := mux.NewRouter()
	r.HandleFunc("/connect", b.handleConnect).Methods("POST")
	r.HandleFunc("/destroy", b.handleDestroy).Methods("POST")

	log.Println("Listening on", cfg.ListenAddr)
	if err := http.ListenAndServe(cfg.ListenAddr, r); err != nil {
		log.Fatal(err)
	}
}
