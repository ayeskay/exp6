#!/bin/bash

# Check if pycryptodome is installed; exit if not.
# Although we replaced the AES library, this check ensures the environment is ready.
if ! python3 -c "import Crypto" &> /dev/null; then
    # pip install pycryptodome might be needed if you revert.
    # For now, we'll just check for the hashlib module which is standard.
    if ! python3 -c "import hashlib" &> /dev/null; then
        echo "Error: The 'hashlib' module is not available in your Python installation."
        exit 1
    fi
fi

echo "Cleaning up previous log files..."
rm -f Exp*.txt

echo "Starting the third-party server in the background..."
python3 3rd_party.py > /dev/null &
TP_PID=$!
sleep 3 # Allow server to initialize

# --- Start and Register Listener Peers ---
echo "Starting and registering listener peers (this may take a moment for key generation)..."
pids=()

(echo "alpha"; echo "1"; sleep 90) | python3 peer.py > /dev/null &
pids+=($!)
echo "Alpha listener is starting..."
sleep 5

(echo "bravo"; echo "1"; sleep 90) | python3 peer.py > /dev/null &
pids+=($!)
echo "Bravo listener is starting..."
sleep 5

(echo "charlie"; echo "1"; sleep 90) | python3 peer.py > /dev/null &
pids+=($!)
echo "Charlie listener is starting..."
sleep 5

(echo "delta"; echo "1"; sleep 90) | python3 peer.py > /dev/null &
pids+=($!)
echo "Delta listener is starting..."
sleep 5

echo "All listener peers are running and ready to receive messages."

# --- Message Sending Sequence ---
echo "Starting the message sending sequence..."

# Alpha sends messages to Bravo, Charlie, and Delta
echo "Alpha is sending messages..."
(echo "alpha"; echo "2"; echo "bravo"; echo "Hi Bravo, from Alpha"; echo "2"; echo "charlie"; echo "Hi Charlie, from Alpha"; echo "2"; echo "delta"; echo "Hi Delta, from Alpha"; echo "3") | python3 peer.py > /dev/null
echo "Alpha has sent its messages."
sleep 3

# Bravo sends messages to Charlie and Delta
echo "Bravo is sending messages..."
(echo "bravo"; echo "2"; echo "charlie"; echo "Hi Charlie, from Bravo"; echo "2"; echo "delta"; echo "Hi Delta, from Bravo"; echo "3") | python3 peer.py > /dev/null
echo "Bravo has sent its messages."
sleep 3

# Charlie sends a message to Delta
echo "Charlie is sending a message..."
(echo "charlie"; echo "2"; echo "delta"; echo "Hi Delta, from Charlie"; echo "3") | python3 peer.py > /dev/null
echo "Charlie has sent its message."

echo "All messages have been sent successfully."

# --- Shutdown ---
echo "Simulation complete. Shutting down all processes..."
kill $TP_PID
kill "${pids[@]}" > /dev/null 2>&1
echo "Cleanup complete."

# Display the final log file
echo "--- Final Log File ---"
LOG_FILE_NAME=$(ls Exp*.txt 2>/dev/null | head -n 1)
if [ -f "$LOG_FILE_NAME" ]; then
    cat "$LOG_FILE_NAME"
else
    echo "Log file not found."
fi
