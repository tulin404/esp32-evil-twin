# ESP32 Evil Twin — Wi-Fi Security Research

<p align="center">
  <i>
    Exploring Wi-Fi infrastructure, wireless security and
    802.11 management frames through embedded systems.
  </i>
</p>

## Overview

An educational C++ project developed for the ESP32, exploring the mechanics behind Evil Twin attacks and wireless network security.

The project investigates how rogue access points, DNS redirection, captive portals and IEEE 802.11 management frames interact within a wireless environment.

Built as a hands-on learning experience to better understand wireless networking, embedded programming and the security implications of Wi-Fi infrastructure.

## Technical Concepts

- **IEEE 802.11:** Wireless communication and management frames.
- **Access Points:** Wireless network infrastructure and AP behavior.
- **Promiscuous Mode:** Passive observation of wireless traffic.
- **DNS:** DNS request handling and redirection.
- **Captive Portals:** HTTP-based network authentication interfaces.
- **Embedded Networking:** Wi-Fi interfaces and low-level ESP32 functionality.
- **Wireless Security:** Rogue access points and authentication-related threats.

## Technology Stack

| Technology | Purpose |
|---|---|
| C++ | Firmware implementation |
| ESP32 | Embedded hardware |
| Arduino Framework | Hardware abstraction and development |
| PlatformIO | Build system and project management |
| ESP-IDF Wi-Fi APIs | Low-level wireless functionality |

## Project Structure

```text
esp32-evil-twin/
├── src/
│   └── main.cpp
├── platformio.ini
├── compile_commands.json
└── README.md
```

## Learning Objectives

This project is part of my exploration of the lower layers of networking and embedded systems.

The main learning objectives include:

- Understanding how Wi-Fi infrastructure operates internally.
- Exploring IEEE 802.11 management frame structures.
- Understanding the relationship between DNS, HTTP and captive portals.
- Investigating wireless security vulnerabilities.
- Exploring low-level ESP32 networking capabilities.
- Connecting network engineering concepts with embedded C++ programming.

## Safety & Responsible Use

This project is intended exclusively for educational research in isolated, controlled environments with explicitly authorized devices and networks.

Evil Twin techniques, wireless deauthentication and credential interception can disrupt connectivity and compromise sensitive information.

Never use these techniques against networks or devices without explicit authorization. Use synthetic credentials and controlled test environments for security research.

## Author

**Túlio**

Software Engineering student interested in infrastructure, networking, Linux internals, cybersecurity and embedded systems.

