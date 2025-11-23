FROM golang:1.25.0-windowsservercore-ltsc2022 AS builder
WORKDIR /src
COPY . .
RUN go build -o backend.exe src/server/main.go

FROM mcr.microsoft.com/windows/nanoserver:ltsc2022
WORKDIR /app
COPY --from=builder /src/backend.exe .
ENV DOCKER_HOST=npipe:////./pipe/docker_engine
EXPOSE 8080
CMD ["backend.exe"]