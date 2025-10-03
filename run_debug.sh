#!/bin/bash

echo "--- STARTING UNBUFFERED DEBUG RUN ---"

# First, ensure no old processes are running
echo "Cleaning up any leftover Python processes..."
killall python3 > /dev/null 2>&1
sleep 1

# Check for necessary modules
if ! python3 -c "import hashlib" &> /dev/null; then
    echo "Error: The 'hashlib' module is not available in your Python installation."
    exit 1
fi

echo "Cleaning up previous log files..."
rm -f Exp*.txt

echo "Starting the third-party server in the background..."
# Use python3 -u to force unbuffered output from the server
python3 -u 3rd_party.py &
TP_PID=$!
sleep 3 # Allow server to initialize

# --- Start Listener Peer (Bravo) ---
echo "Starting 'bravo' as a listener peer..."
# Use python3 -u to force unbuffered output from the peer
(echo "bravo"; echo "1"; sleep 60) | python3 -u peer.py &
BRAVO_PID=$!
# Wait for Bravo to generate keys and register
sleep 10

echo "Bravo is now listening for messages."

# --- Start Sender Peer (Alpha) ---
echo "Starting 'alpha' as a sender peer to send one message to 'bravo'..."
# Use python3 -u to force unbuffered output from the peer
(echo "alpha"; echo "1"; sleep 5; echo "2"; echo "bravo"; echo "This is a debug message."; echo "3") | python3 -u peer.py
echo "Alpha has finished its sending task."
sleep 5 # Allow time for Bravo to receive and log the message

# --- Shutdown ---
echo "Simulation complete. Shutting down all processes..."
kill $TP_PID $BRAVO_PID > /dev/null 2>&1
echo "Cleanup complete."

# Display the final log file
echo "--- Final Log File ---"
LOG_FILE_NAME=$(ls Exp*.txt 2>/dev/null | head -n 1)
if [ -f "$LOG_FILE_NAME" ]; then
    cat "$LOG_FILE_NAME"
else
    echo "Log file not found. Check the terminal output above for errors."
fi
