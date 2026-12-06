# Passive Network Discovery

A small experimental framework for **passive network discovery** and **communication graph reconstruction** in the context of **Security Digital Twins**.

The project shows that, by observing network traffic over increasing time windows, it is possible to progressively reconstruct a communication graph **without necessarily discovering all the assets actually present in the infrastructure**.

## Pipeline

![Project pipeline](docs/pipeline.png)

## Scenario

The Docker lab contains four nodes on an isolated bridge network:

- **Client**
- **Web Server**
- **Database**
- **Idle Node**

Scheduled traffic:

- **T = 5s** → Client → Web Server
- **T = 20s** → Web Server → Database
- **T = 40s** → End of experiment

The **Idle Node** remains active but does not generate application traffic.

## Workflow

1. **Docker Infrastructure**  
   A small ICT infrastructure is created with Docker Compose and static IP addresses.

2. **Traffic Capture**  
   `tcpdump` captures traffic from the containers and produces four PCAP files, which are then merged into a single `traffic.pcap`.

3. **Zeek Analysis**  
   Zeek analyzes the PCAP and extracts structured connection records (`connections.json`) over cumulative observation windows.

4. **Graph Reconstruction**  
   NetworkX reconstructs the directed communication graphs and compares them with the ground truth.

## Main Technologies

- **Docker / Docker Compose**
- **tcpdump / libpcap**
- **Zeek**
- **Python**
- **NetworkX**
- **Matplotlib**

## Results

Reference experiment: `captures/run05`.

| Observation window | Node completeness | Edge completeness |
|---|---:|---:|
| 10s | 50% (2/4) | 50% (1/2) |
| 25s | 75% (3/4) | 100% (2/2) |
| 40s | 75% (3/4) | 100% (2/2) |

### Topology Reconstruction

![Topology comparison](captures/run05/graphs/topology_comparison.png)

### Discovery Completeness

![Discovery completeness](captures/run05/graphs/completeness.png)

The Idle Node remains undiscovered because it does not
participate in any observed TCP/UDP communication.

> **Key takeaway:** Complete discovery of scheduled
> communications does not guarantee complete discovery
> of all assets.

## Repository Structure

```text
.
├── docker-compose.yml
├── Dockerfile
├── lab.py
├── inventory.json
├── generate_traffic.py
├── verify_lab.py
├── verify_capture.py
├── Dockerfile.capture
├── capture_traffic.py
├── pcap_merge.py
├── analyze_zeek.py
├── build_graphs.py
├── plot_graphs.py
├── reference_flows.json
├── requirements.graphs.txt
├── test_lab.py
├── test_capture.py
├── test_zeek.py
├── test_graphs.py
├── captures/
│   └── run05/
│       ├── traffic.pcap
│       ├── raw/
│       ├── zeek/
│       └── graphs/
└── docs/
    └── pipeline.png