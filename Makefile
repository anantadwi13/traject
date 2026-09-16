.PHONY: build test vet fmt e2e-up e2e-down clean

build:
	go build -o traject ./cmd/traject
	go build -o echoserver ./e2e/cmd/echoserver
	go build -o gentestcert ./e2e/cmd/gentestcert

test:
	go test ./... -race

vet:
	go vet ./...

fmt:
	gofmt -l .

e2e-up:
	# certgen is a one-shot init container (depends_on:
	# condition: service_completed_successfully). Naming only the
	# long-running/test services here keeps --abort-on-container-exit's
	# watch off certgen's expected exit — otherwise its exit fires the
	# abort before e2e-runner even starts, and the real completion never
	# re-triggers it, leaving traject/echoserver running forever.
	docker compose -f docker-compose.e2e.yml up --build --abort-on-container-exit --exit-code-from e2e-runner echoserver traject e2e-runner

e2e-down:
	docker compose -f docker-compose.e2e.yml down -v

clean:
	rm -f traject echoserver gentestcert
