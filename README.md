# Reliable UDP Protocol

This project implements a reliable transport protocol over UDP, mimicking key features of TCP such as connection establishment (3-way handshake), reliability (sequencing, ACKs, retransmissions), flow control (sliding window), and connection teardown.

## Features

- **Reliable Data Transfer**: Guarantees delivery using Sequence/Acknowledgement numbers and retransmissions.
- **Connection Oriented**: Uses a 3-way handshake (SYN, SYN-ACK, ACK) to establish connections and a 4-way handshake (FIN, ACK, FIN, ACK) to close them.
- **Flow Control**: Implements a sliding window mechanism with advertised window sizes.
- **Packet Loss Simulation**: Built-in capability to simulate packet loss to test reliability mechanisms.
- **Modes of Operation**:
  - **File Transfer**: Send files reliably from client to server.
  - **Chat Mode**: Bidirectional text messaging.

## Compilation

To build the project, simply run:

```bash
make
```

This will generate two executables: `client` and `server`.

*Note: This project requires OpenSSL development libraries (`libssl-dev`) for MD5 checksum calculation.*

## Usage

### 1. Server

Start the server by specifying the port.

```bash
./server <port> [options] [loss_rate]
```

- `port`: The UDP port to listen on.
- `loss_rate`: (Optional) Float between 0.0 and 1.0 to simulate packet drop probability (e.g., `0.1` for 10% loss).
- `--chat`: (Optional) Enable chat mode.

**Examples:**
```bash
./server 8080                  # Standard file receiver
./server 8080 0.2              # File receiver with 20% packet loss simulation
./server 8080 --chat           # Chat server
```

### 2. Client

The client can run in either File Transfer mode or Chat mode.

#### File Transfer Mode
Sends a file to the server.

```bash
./client <server_ip> <server_port> <input_file> <output_file_name> [loss_rate]
```

- `server_ip`: IP address of the server (e.g., `127.0.0.1`).
- `server_port`: Port the server is listening on.
- `input_file`: Path to the local file to send.
- `output_file_name`: The name the file should be saved as on the server.
- `loss_rate`: (Optional) Simulated packet loss probability.

**Example:**
```bash
./client 127.0.0.1 8080 mydata.txt uploaded_data.txt
```

#### Chat Mode
Starts an interactive chat session.

```bash
./client <server_ip> <server_port> --chat [loss_rate]
```

**Example:**
```bash
./client 127.0.0.1 8080 --chat
```
Type messages and press Enter to send. Type `/quit` to disconnect.

## Logging

You can enable detailed protocol logging (packet sends, receives, retransmissions, window updates) by setting the `RUDP_LOG` environment variable to any value other than "0".

```bash
export RUDP_LOG=1
./server 8080
```

Logs will be written to `server_log.txt` and `client_log.txt`.

## Protocol Header

The SHAM protocol uses a custom header structure packed at the beginning of every UDP packet:

```c
struct sham_header {
    uint32_t seq_num;     // Sequence number
    uint32_t ack_num;     // Acknowledgement number
    uint16_t flags;       // Flags (SYN=1, ACK=2, FIN=4)
    uint16_t window_size; // Advertised window size
    uint16_t len;         // Data length
};
```
