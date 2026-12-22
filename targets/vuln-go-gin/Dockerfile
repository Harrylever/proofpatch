FROM golang:1.22-bookworm
WORKDIR /app
ENV CGO_ENABLED=0 GOTOOLCHAIN=local HOME=/tmp
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN go build -o /app/server . && chown -R 65534:65534 /app
USER 65534:65534
EXPOSE 8080
CMD ["/app/server"]
