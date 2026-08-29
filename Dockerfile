FROM golang:1.23 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/traject ./cmd/traject
RUN CGO_ENABLED=0 go build -o /out/echoserver ./cmd/echoserver
RUN CGO_ENABLED=0 go build -o /out/gentestcert ./cmd/gentestcert

FROM gcr.io/distroless/static-debian12
COPY --from=build /out/traject /usr/local/bin/traject
COPY --from=build /out/echoserver /usr/local/bin/echoserver
COPY --from=build /out/gentestcert /usr/local/bin/gentestcert
ENTRYPOINT ["/usr/local/bin/traject"]
