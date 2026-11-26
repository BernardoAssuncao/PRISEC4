# PRISEC IV — A Dynamic Cryptographic Approach for Secure IoT Environments

PRISEC IV is a Python research prototype that builds layered encryption pipelines at runtime. It explores how the same user-selected configuration can produce different ordered sequences of cryptographic algorithms, and measures the processing overhead of doing so.

This repository contains the prototype, an interactive web interface, and the scripts and results used in the experimental evaluation.

## How It Works

PRISEC III used predefined cryptographic pipelines. PRISEC IV separates the configuration into two controls: the **level** determines how many algorithms are selected dynamically, and the **method** defines which additional cryptographic layers are applied.

1. The user selects a level, a method, and a payload size.
2. A per-run seed initializes an HMAC-SHA256-based pseudo-random number generator, which selects an ordered sequence from a central pool of 11 AES- and ChaCha-based options.
3. The combination history checks the sequence against the previous three sequences for the same configuration and triggers a new selection if it finds a repeat.
4. The engine applies the selected algorithms and the method-specific layers. Decryption uses the recorded metadata to reverse the pipeline and checks whether the recovered payload matches the original.

### Levels and Methods

| Level | Dynamically selected algorithms | Possible ordered sequences |
| --- | ---: | ---: |
| 1 | 2 | 110 |
| 2 | 3 | 990 |
| 3 | 4 | 7,920 |
| 4 | 5 | 55,440 |

| Method | Additional cryptographic layers |
| --- | --- |
| Guest | None |
| Basic | ECC |
| Advanced | ECC and RSA |
| Admin | ECC, RSA, and HMAC-SHA512 |

The centralized algorithm pool makes it possible to update the available algorithms without redefining each pipeline. PRISEC IV adds **AES-SIV** to the pool and removes **Blowfish**.

## Experimental Evaluation

The evaluation covered payload recovery, execution time, pipeline diversity, and comparison with PRISEC III. The main benchmark ran **6.4 million tests** using 1 MB payloads across all 16 level and method configurations.

| Measurement | Result |
| --- | --- |
| Average total execution time with 1 MB payloads | 8.7 ms at Level 1 / Guest and 28.9 ms at Level 4 / Admin |
| Level 4 pipeline diversity | 55,399 of 55,440 possible sequences observed in 400,000 Level 4 / Guest runs |
| Dynamic selection overhead in a fixed-pipeline test | 0.40 ms at 1 MB and 0.55 ms at 100 MB, representing 2.87% and 0.05% of total execution time, respectively |

The benchmarks ran on Windows 11 Pro with an AMD Ryzen 7 7735HS, 32 GB of RAM, and Python 3.13.6. Validation on physical IoT devices remains future work.

## Interactive Demo

The web interface supports all four levels and methods and payload sizes from 1 MB to 100 MB. Each run displays the selected pipeline, encryption and decryption timings, the overhead of generating the pipeline, and whether the recovered payload matches the original.

The prototype uses **PyCryptodome** and **cryptography**. Experimental measurements were exported to spreadsheets for analysis.
