
all: build

build:
	go mod tidy
	go build -o ./csc-wrapper main.go
