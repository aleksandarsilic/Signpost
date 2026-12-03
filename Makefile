.PHONY: run test race vet build docker

run:
	go run ./cmd/signpost

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

build:
	go build -trimpath -o bin/signpost ./cmd/signpost

docker:
	docker compose up --build
