FROM golang:1.21-windowsservercore-ltsc2022 AS builder
WORKDIR /src
COPY . .
RUN go build -o backend.exe .

FROM mcr.microsoft.com/windows/nanoserver:ltsc2022
WORKDIR /app
COPY --from=builder /src/backend.exe .
ENV LISTEN_ADDR=:8080
ENV DOCKER_IMAGE=nanossh:latest  
ENV API_URL=http://localhost:8080
ENV DOCKER_HOST=npipe:////./pipe/docker_engine
EXPOSE 8080
CMD ["backend.exe"]