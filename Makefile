# Makefile for Diffie-Hellman Key Exchange Project
# SE6003 Cryptography AY 2025

.PHONY: run clean help

# Default target
help:
	@echo "Diffie-Hellman Key Exchange Project"
	@echo "==================================="
	@echo "Available targets:"
	@echo "  make run     - Run the main demonstration"
	@echo "  make prime   - Generate a 2048-bit prime number"
	@echo "  make clean   - Clean generated files"
	@echo "  make help    - Show this help message"

# Run the main program
run:
	@echo "Running Diffie-Hellman Key Exchange Demonstration...Please wait until it gets done"
	python main.py

# Generate a large prime number
prime:
	@echo "Generating 2048-bit prime number..."
	python -c "from prime_utils import generate_large_prime; print('Prime:', generate_large_prime(2048))"

# Clean generated files
clean:
	@echo "Cleaning generated files..."
	@find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name "*.pyc" -delete 2>/dev/null || true
	@find . -name "*.log" -delete 2>/dev/null || true
	@echo "Clean completed"

# Alias for run
all: run