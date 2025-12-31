.PHONY: build for\:nic

build:
	cargo build --release

for\:nic: build
	mkdir -p "$(HOME)/bin"
	cp target/release/killer "$(HOME)/bin/killer"
