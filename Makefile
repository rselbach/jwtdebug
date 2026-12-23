.PHONY: all build check clean install lint test

BINARY_NAME := jwtdebug
BUILD_DIR := build

all: build

build:
	@echo "Building $(BINARY_NAME)..."
	@mkdir -p "$(BUILD_DIR)"
	@blood build -o "$(BUILD_DIR)/$(BINARY_NAME)"
	@echo "Build successful: $(BUILD_DIR)/$(BINARY_NAME)"

check:
	@blood check

lint:
	@blood lint

test:
	@echo "Running Blood tests..."
	@blood test

clean:
	@echo "Cleaning..."
	@rm -rf "$(BUILD_DIR)" ".blood"
	@echo "Done!"

install: build
	@cp "$(BUILD_DIR)/$(BINARY_NAME)" /usr/local/bin/$(BINARY_NAME)
