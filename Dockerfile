FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/traject ./cmd/traject
RUN CGO_ENABLED=0 go build -o /out/echoserver ./e2e/cmd/echoserver
RUN CGO_ENABLED=0 go build -o /out/gentestcert ./e2e/cmd/gentestcert

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/traject /usr/local/bin/traject
COPY --from=build /out/echoserver /usr/local/bin/echoserver
COPY --from=build /out/gentestcert /usr/local/bin/gentestcert
ENTRYPOINT ["/usr/local/bin/traject"]
