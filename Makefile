.PHONY: web build test vet docker deploy clean

VERSION := $(shell cat VERSION)

web:
	cd web && (test -d node_modules || npm install --no-audit --no-fund) && npm run build

build: web
	mkdir -p internal/webui/dist
	find internal/webui/dist -mindepth 1 ! -name .gitkeep -delete
	cp -r web/dist/. internal/webui/dist/
	mkdir -p bin
	go build -trimpath -ldflags "-s -w" -o bin/wifi-test-tool ./cmd/server

test:
	go test ./...

vet:
	go vet ./...

docker:
	docker compose -f deploy/docker/docker-compose.yml build

deploy:
	python scripts/deploy_to_remote.py --up --frag-tar ../Fragattacks/docker_image/fragattacks.tar.gz

clean:
	rm -rf bin web/dist web/node_modules internal/webui/dist/*
	touch internal/webui/dist/.gitkeep
