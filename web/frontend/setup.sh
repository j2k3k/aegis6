#!/bin/bash
# Aegis-6 KERNELCON Frontend Setup — Linux/macOS
# Run this to install dependencies and rebuild the UI after making changes.
# End users do NOT need to run this — dist/ is pre-built.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Check for Node.js
if ! command -v node &> /dev/null; then
    echo "Node.js not found. Installing..."
    if command -v apt-get &> /dev/null; then
        # Debian/Ubuntu/Raspberry Pi OS
        curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
        sudo apt-get install -y nodejs
    elif command -v dnf &> /dev/null; then
        # Fedora/RHEL
        curl -fsSL https://rpm.nodesource.com/setup_20.x | sudo bash -
        sudo dnf install -y nodejs
    elif command -v pacman &> /dev/null; then
        # Arch
        sudo pacman -S nodejs npm
    elif command -v brew &> /dev/null; then
        # macOS with Homebrew
        brew install node
    else
        echo "ERROR: Could not detect package manager. Install Node.js 18+ manually:"
        echo "  https://nodejs.org/en/download"
        exit 1
    fi
fi

NODE_VERSION=$(node -v | sed 's/v//' | cut -d. -f1)
if [ "$NODE_VERSION" -lt 18 ]; then
    echo "ERROR: Node.js 18+ required (found v$(node -v))"
    exit 1
fi

echo "Node.js $(node -v) / npm $(npm -v)"
echo "Installing dependencies..."
if [ -f "package-lock.json" ]; then
    npm ci
else
    npm install
fi

echo "Building frontend..."
npm run build

echo ""
echo "✓ Frontend built successfully!"
echo "  Output: $(pwd)/dist/"
echo "  Start Aegis-6 normally — Flask will serve the new UI."
