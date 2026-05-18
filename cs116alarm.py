from scapy.all import sniff
import argparse
import base64
import logging
import re


# -----------------------------------------------------------------------------
# Configuration
# -----------------------------------------------------------------------------

logging.basicConfig(level=logging.WARNING)

incident_number = 0
found_username = None


# -----------------------------------------------------------------------------
# Helper Functions
# -----------------------------------------------------------------------------

def alert(message):
    """
    Prints a formatted alert message and increments the incident counter.
    """
    global incident_number

    incident_number += 1
    print(f"ALERT #{incident_number}: {message}")


def decode_payload(packet):
    """
    Safely decodes a TCP payload into ASCII text.
    Returns None if decoding fails.
    """
    try:
        return packet['TCP'].load.decode('ascii').strip()
    except (AttributeError, UnicodeDecodeError):
        return None


# -----------------------------------------------------------------------------
# Packet Processing
# -----------------------------------------------------------------------------

def packetcallback(packet):
    """
    Callback function used by Scapy sniff().
    Inspects packets for basic scans and cleartext credential exposure.
    """
    global found_username

    # Only inspect TCP packets
    if not packet.haslayer('TCP'):
        return

    source_ip = packet['IP'].src
    destination_port = packet['TCP'].dport
    flags = packet['TCP'].flags

    # -------------------------------------------------------------------------
    # Scan Detection
    # -------------------------------------------------------------------------

    # NULL scan
    if flags == 0:
        alert(f"NULL scan detected from {source_ip} ({destination_port})")
        return

    # FIN scan
    if flags == 'F':
        alert(f"FIN scan detected from {source_ip} ({destination_port})")
        return

    # XMAS scan
    if str(flags) == "FPU":
        alert(f"XMAS scan detected from {source_ip} ({destination_port})")
        return

    # SMB scan
    if destination_port in [445, 139]:
        alert(f"SMB scan detected from {source_ip} ({destination_port})")
        return

    # RDP scan
    if destination_port == 3389:
        alert(f"RDP scan detected from {source_ip} ({destination_port})")
        return

    # VNC scan
    if destination_port == 5900:
        alert(f"VNC scan detected from {source_ip} ({destination_port})")
        return

    # -------------------------------------------------------------------------
    # Payload-Based Detection
    # -------------------------------------------------------------------------

    if destination_port not in [80, 21, 143]:
        return

    packet_payload = decode_payload(packet)

    if packet_payload is None:
        return

    # Nikto detection
    if "Nikto" in packet_payload:
        alert(f"NIKTO scan detected from {source_ip} ({destination_port})")
        return

    # -------------------------------------------------------------------------
    # HTTP Basic Authentication Detection
    # -------------------------------------------------------------------------

    if destination_port == 80:
        try:
            match = re.search(
                r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)",
                packet_payload
            )

            if match:
                encoded_credentials = match.group(1)

                # Remove whitespace/newlines
                encoded_credentials = encoded_credentials.strip()
                
                # Fix missing Base64 padding if necessary
                missing_padding = len(encoded_credentials) % 4
                
                if missing_padding:
                    encoded_credentials += '=' * (4 - missing_padding)
                    
                decoded_credentials = (
                    base64.b64decode(encoded_credentials)
                    .decode('ascii')
                    )

                username, password = decoded_credentials.split(":", 1)

                alert(
                    f"Credentials sent in cleartext "
                    f"({destination_port}) "
                    f"(username: {username}, password: {password})"
                )

        except (
            IndexError,
            ValueError,
            base64.binascii.Error
        ) as error:
            logging.warning(
                f"HTTP credential parsing failed: {error}"
            )

    # -------------------------------------------------------------------------
    # FTP Credential Detection
    # -------------------------------------------------------------------------

    elif destination_port == 21:
        try:
            if "USER" in packet_payload:
                found_username = (
                    packet_payload.split("USER")[1].strip()
                )

            elif "PASS" in packet_payload:
                password = (
                    packet_payload.split("PASS")[1].strip()
                )

                alert(
                    f"Credentials sent in cleartext "
                    f"({destination_port}) "
                    f"(username: {found_username}, password: {password})"
                )

        except IndexError as error:
            logging.warning(f"FTP credential parsing failed: {error}")

    # -------------------------------------------------------------------------
    # IMAP Credential Detection
    # -------------------------------------------------------------------------

    elif destination_port == 143:
        try:
            if "LOGIN" in packet_payload:
                login_data = (
                    packet_payload.split("LOGIN")[1]
                    .replace('"', '')
                    .strip()
                )

                parts = login_data.split()

                if len(parts) >= 2:
                    username = parts[0]
                    password = parts[1]

                    alert(
                        f"Credentials sent in cleartext "
                        f"({destination_port}) "
                        f"(username: {username}, password: {password})"
                    )

        except IndexError as error:
            logging.warning(f"IMAP credential parsing failed: {error}")


# -----------------------------------------------------------------------------
# Main Program
# -----------------------------------------------------------------------------

parser = argparse.ArgumentParser(
    description="A network sniffer that identifies basic vulnerabilities"
)

parser.add_argument(
    '-i',
    dest='interface',
    default='eth0',
    help='Network interface to sniff on'
)

parser.add_argument(
    '-r',
    dest='pcapfile',
    help='A PCAP file to read'
)

args = parser.parse_args()


# -----------------------------------------------------------------------------
# PCAP File Mode
# -----------------------------------------------------------------------------

if args.pcapfile:
    try:
        print(f"Reading PCAP file {args.pcapfile}...")
        sniff(offline=args.pcapfile, prn=packetcallback)

    except FileNotFoundError:
        print(f"Error: File '{args.pcapfile}' was not found.")

    except PermissionError:
        print(f"Error: Permission denied reading '{args.pcapfile}'.")

    except Exception as error:
        print(f"Error reading PCAP file '{args.pcapfile}': {error}")


# -----------------------------------------------------------------------------
# Live Sniffing Mode
# -----------------------------------------------------------------------------

else:
    print(f"Sniffing on interface {args.interface}...")

    try:
        sniff(iface=args.interface, prn=packetcallback)

    except PermissionError:
        print("Error: Unable to read network traffic. Are you root/admin?")

    except Exception as error:
        print(f"Sniffing failed: {error}")