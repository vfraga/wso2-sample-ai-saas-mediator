#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

echo "Installing Dependencies..."
pip install -r requirements.txt

echo "Running Setup Script..."
python setup.py

echo "Ready! Run the following commands in separate terminals:"
echo "   1. uvicorn server:app --port 8000 --reload"
echo "   2. python agent.py"
