#!/usr/bin/env bash
set -e
echo "[*] Installing JIHĀZ-OSINT dependencies..."
mkdir -p ~/.local/bin
cp osint ~/.local/bin/osint
chmod +x ~/.local/bin/osint

python3 -m pip install --user --upgrade rich phonenumbers maigret holehe bbot

if ! echo "$PATH" | grep -q "$HOME/.local/bin"; then
    echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
fi

if command -v ollama >/dev/null 2>&1; then
    echo "[*] Pulling jihaz-1b from Hugging Face into Ollama..."
    ollama pull hf.co/crazyizzy/jihaz-1b && ollama cp hf.co/crazyizzy/jihaz-1b jihaz-1b
else
    echo "[!] Ollama not found. Install Ollama and run: ollama pull hf.co/crazyizzy/jihaz-1b"
fi

echo "[✓] Installed to ~/.local/bin/osint — run 'osint' to launch."
