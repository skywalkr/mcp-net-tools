# Build stage
FROM golang:1.24-bookworm AS builder

# Set the working directory
WORKDIR /app

# Copy go.mod and go.sum files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy the source code
COPY . .

# Build the application
RUN go build -o mcp-net-tools .

# Final stage
FROM debian:bookworm-slim

# Update package lists and install nginx and git
RUN apt-get update && \
    apt-get install -y snmp && \
    rm -rf /var/lib/apt/lists/*

# Create a non-root user
RUN useradd -r -u 1000 -m mcp-net-tools

# Set the working directory
WORKDIR /app

# Copy the binary from the builder stage
COPY --from=builder --chown=1000:1000 /app/mcp-net-tools /app/

# Copy the default configuration file
COPY config.yml /etc/mcp-net-tools/config.yml

# Use the non-root user
USER mcp-net-tools

# Expose the port the app runs on
EXPOSE 8000

# Run the application
ENTRYPOINT ["/app/mcp-net-tools"]
CMD        ["--config-file=/etc/mcp-net-tools/config.yml", "--transport=http", "--transport-address=0.0.0.0:8000"]