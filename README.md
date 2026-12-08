# dfir-portfolio
Python projects for digital forensics portfolio

# Network and host triage 
This project merges Suricata and Windows events into a UTC timeline with references back to the evidence. It also compares a learned flow ranker with an alerts-first baseline. I verified the workflow on synthetic captures. The model showed no improvement on those examples.

# Windows executable triage
This project reports file hashes, sections, permissions, entropy, and imports without running the executable. I verified it on 32-bit and 64-bit Windows Notepad.
