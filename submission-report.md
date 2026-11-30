# Submission Report

- Submission generated at 11/30/2026 at 21:38:43

- Machine info: Linux runnervm3lb7s 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

# Project P4 Packet Capture and Analysis

- Name: Lael Matthews
- Email: laelmatthews@u.boisestate.edu
- Class: CS525

## Known Bugs or Issues

No known bugs or issues are present. Only one small section is excluded from the coverage report: a defensive unexpected-status branch in `src/lab.c`. A valid, initialized pcap reader can only return PCAP_OK, PCAP_END, or PCAP_TRUNCATED, so this branch is unreachable during normal operation. The test may not even be necessary, but I left it in anyway.

## Experience

Creating the code for this project was quick with Copilot CLI, and I did not encounter many mistakes. Some formatting issues, such as using "A" for ACK instead of ".", omitting "[ ]", and failing to specify ARP requests and replies in the descriptions, were quickly corrected. Wireshark's output matched my results, with a couple of exceptions explained in the analysis. My biggest concern was accidentally letting Copilot implement a parsing method or perform another action prohibited by the project guidelines. The code seems compliant after I reviewed it against those guidelines.

When cross-checking the results against Wireshark, the Conversations window matched my flow summary, although the conversations were not in the same order. There were some discrepancies when comparing the snaplen and malformed pcaps, which are explained further in the analysis section. It was nice to learn how to display checksums and turn off relative sequence numbers. I used the raw sequence numbers when comparing results, and they matched. In `snaplen.pcap`, Wireshark specifically states, "Packet size limited during capture," making it clear that the full packet was not captured.

I did try running a capture myself using tcpdump and it returned 62 frames with a summary of 6 conversations. I did notice the cksum=bad but also some cksum=ok. The ok values were on the packets received which makes sense because they don't fall under the packets sent scenario where the network card computes the checksum after the capture has already copied the segment. This is a similar artifact to the 42 vs 60 byte ARP question. It's not surprising that there were 6 conversations when only one was to example.com. I think the other conversations were background services that the codespaces VM was using. 

## Design

The project has three layers: reading capture records, parsing network protocols, and reporting decoded frames and flow statistics.

The `pcap.h` layer reads records from a capture stored in a memory buffer; it does not parse network protocols or read files. It validates the pcap global header and checks that each record header and packet body fit within the available data. Its status values indicate success, the end of the capture, truncated data, or invalid input. Each record provides a packet’s timestamp, lengths, and packet data for the next layer.

The `headers.h` layer defines structures and parsing functions for Ethernet, ARP, IPv4, TCP, and UDP headers. Each parser receives a pointer and a length, then either fills in the corresponding structure or returns a status indicating success, truncated data, or invalid data. The layer also provides checksum and formatting helpers for MAC addresses, IPv4 addresses, and TCP flags.

The `report.h` layer uses the pcap reader and protocol parsers to decode frames and produce formatted frame output. Each frame report contains information such as the frame number, timestamp, and a description of the decoded packet. Separately, a flow table aggregates packet and byte counts by flow and is used to produce the summary.

The main function handles command-line options and reads the capture file into memory. It then calls the reporting functions, which write the frame output and/or flow summary to the supplied output stream, usually the terminal.

## Analysis - Wireshark

| Capture | Flow | Your packets | Your bytes | Wireshark packets | Wireshark bytes |
|---|---|---:|---:|---:|---:|
|day-in-the-life|UDP 0.0.0.0:68 <> 255.255.255.255:67|2|684|2|684|
|day-in-the-life|UDP 68.85.2.1:67 <> 255.255.255.255:68|2|684|2|684|
|day-in-the-life|UDP 68.85.2.101:51334 <> 68.87.71.226:53|2|164|2|164|
|day-in-the-life|TCP 64.233.169.105:80 <> 68.85.2.101:49152|13|4403|13|4403|
|day-in-the-life|UDP 64.233.169.105:33434 <> 68.85.2.101:41337|1|82|1|82|
|day-in_the-life-be|UDP 0.0.0.0:68 <> 255.255.255.255:67|2|684|2|684|
|day-in-the-life-be|UDP 68.85.2.1:67 <> 255.255.255.255:68|2|684|2|684|
|day-in-the-life-be|UDP 68.85.2.101:51334 <> 68.87.71.226:53|2|164|2|164|
|day-in-the-life-be|TCP 64.233.169.105:80 <> 68.85.2.101:49152|13|4403|13|4403|
|day-in-the-life-be|UDP 64.233.169.105:33434 <> 68.85.2.101:41337|1|82|1|82|
|snaplen|UDP 0.0.0.0:68 <> 255.255.255.255:67|2|192|2|684|
|snaplen|UDP 68.85.2.1:67 <> 255.255.255.255:68|2|192|2|684|
|snaplen|UDP 68.85.2.101:51334 <> 68.87.71.226:53|2|164|2|164|
|snaplen|TCP 64.233.169.105:80 <> 68.85.2.101:49152|13|918|13|4403|
|snaplen|UDP 64.233.169.105:33434 <> 68.85.2.101:41337|1|82|1|82|
|truncated|UDP 0.0.0.0:68 <> 255.255.255.255:67|2|684|2|684|
|truncated|UDP 68.85.2.1:67 <> 255.255.255.255:68|2|684|2|684|
|truncated|UDP 68.85.2.101:51334 <> 68.87.71.226:53|2|164|2|164|
|truncated|TCP 64.233.169.105:80 <> 68.85.2.101:49152|3|186|3|186|
|malformed|UDP 10.0.0.1:5000 <> 10.0.0.2:6000|1|47|4|188|
|malformed|TCP 10.0.0.1:5000 <> 10.0.0.2:80|1|54|2|108|

Five flows differ between myapp and Wireshark. The first three are from `snaplen.pcap`. The UDP flows `0.0.0.0:68 <> 255.255.255.255:67` and `68.85.2.1:67 <> 255.255.255.255:68`, and the TCP flow `64.233.169.105:80 <> 68.85.2.101:49152`, differ because of how Wireshark calculates bytes in its Conversations window. It reports bytes on the wire rather than captured bytes, which is what we want to compare here. There are two ways to find the actual captured-byte totals. One is to right-click the conversation, select "Apply as Filter," and count the captured bytes in the filtered packet view. Alternatively, tshark can sum them automatically. The following command was used for the TCP flow and produced the same byte count as myapp.

tshark -r snaplen.pcap -Y "ip.addr==68.85.2.101 && ip.addr==64.233.169.105 && tcp.dstport==49152 || tcp.dstport==80" -T fields -e frame.cap_len | awk '{s+=$1} END {print s}'

The other two conflicting results are from the malformed-data flows. These differ because myapp specifically rejects malformed packets and counts only the packet that was formatted correctly. The output matches `malformed.txt`. Wireshark is more permissive and still counts malformed packets, so it counts all four packets in the UDP flow and both packets in the TCP flow that were transmitted.

#### Why do the first DHCP messages come from 0.0.0.0 and go to 255.255.255.255?
The first DHCP messages come from 0.0.0.0 because the device has not yet been assigned an IP address and is requesting one using 0.0.0.0 as its source address. It does not know where the DHCP server is, either, so it has to broadcast the request on the local network using 255.255.255.255.

#### The ARP request is 42 bytes and the reply is 60. Why?
The actual ARP request is only 42 bytes: 14 bytes for the Ethernet header and 28 bytes for the payload. When the request is sent, it is captured at this size before extra padding and the FCS are added. The minimum Ethernet frame size is 64 bytes, so the device that owns the requested IP address sends a 64-byte reply containing its MAC address (14-byte header, 28-byte payload, 18 bytes of padding, and a 4-byte FCS). The FCS is a CRC check that the network interface card (NIC) strips off, so the captured reply is 64 - 4 = 60 bytes.

#### Which frame has a bad checksum, and what did TCP do about it? Name the frames.
Frame 15 has the bad checksum, so TCP dropped the packet. After receiving additional data in frame 16, the receiver does not acknowledge the new data in frame 17 and continues to acknowledge sequence number 2215467234, which was expected after frame 15. The sender then retransmits the data in frame 18, and the receiver acknowledges it in frame 19.

#### What is frame 24, and what made the router send it?
Frame 24 is an ICMP Time to Live Exceeded message. The router sent it because the previous frame had a TTL of 1, so it expired at the first router.

---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
make[1]: Entering directory '/home/runner/work/cs525-p4/cs525-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs525-p4/cs525-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:816:test_pcap_byte_orders:PASS
tests/lab-test.c:817:test_pcap_malformed_and_truncated_files:PASS
tests/lab-test.c:818:test_valid_header_parsers_and_aliases:PASS
tests/lab-test.c:819:test_malformed_header_parsers:PASS
tests/lab-test.c:820:test_checksum_and_format_helpers:PASS
tests/lab-test.c:821:test_decode_ipv4_options_padding_and_tcp_flags:PASS
tests/lab-test.c:822:test_decode_snaplen_and_tcp_checksum_status:PASS
tests/lab-test.c:823:test_decode_arp_udp_fragments_and_malformed_frames:PASS
tests/lab-test.c:824:test_bidirectional_flows_and_table_lifecycle:PASS
tests/lab-test.c:825:test_report_capture_entry_points_and_snaplen:PASS
tests/lab-test.c:826:test_report_capture_both_byte_orders_and_trailing_truncation:PASS
tests/lab-test.c:827:test_main_getopt_capture_arguments:PASS

-----------------------
12 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:816:test_pcap_byte_orders:PASS
tests/lab-test.c:817:test_pcap_malformed_and_truncated_files:PASS
tests/lab-test.c:818:test_valid_header_parsers_and_aliases:PASS
tests/lab-test.c:819:test_malformed_header_parsers:PASS
tests/lab-test.c:820:test_checksum_and_format_helpers:PASS
tests/lab-test.c:821:test_decode_ipv4_options_padding_and_tcp_flags:PASS
tests/lab-test.c:822:test_decode_snaplen_and_tcp_checksum_status:PASS
tests/lab-test.c:823:test_decode_arp_udp_fragments_and_malformed_frames:PASS
tests/lab-test.c:824:test_bidirectional_flows_and_table_lifecycle:PASS
tests/lab-test.c:825:test_report_capture_entry_points_and_snaplen:PASS
tests/lab-test.c:826:test_report_capture_both_byte_orders_and_trailing_truncation:PASS
tests/lab-test.c:827:test_main_getopt_capture_arguments:PASS

-----------------------
12 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      390      389    99%   481
------------------------------------------------------------------------------
TOTAL                                          390      389    99%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:816:test_pcap_byte_orders:PASS
tests/lab-test.c:817:test_pcap_malformed_and_truncated_files:PASS
tests/lab-test.c:818:test_valid_header_parsers_and_aliases:PASS
tests/lab-test.c:819:test_malformed_header_parsers:PASS
tests/lab-test.c:820:test_checksum_and_format_helpers:PASS
tests/lab-test.c:821:test_decode_ipv4_options_padding_and_tcp_flags:PASS
tests/lab-test.c:822:test_decode_snaplen_and_tcp_checksum_status:PASS
tests/lab-test.c:823:test_decode_arp_udp_fragments_and_malformed_frames:PASS
tests/lab-test.c:824:test_bidirectional_flows_and_table_lifecycle:PASS
tests/lab-test.c:825:test_report_capture_entry_points_and_snaplen:PASS
tests/lab-test.c:826:test_report_capture_both_byte_orders_and_trailing_truncation:PASS
tests/lab-test.c:827:test_main_getopt_capture_arguments:PASS

-----------------------
12 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### headers.h

```c

#ifndef HEADERS_H
#define HEADERS_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    /* Result of a bounded header parse. */
    PARSE_OK = 0,
    PARSE_TRUNCATED = 1,
    PARSE_INVALID = 2
} ParseStatus;

typedef struct {
    /* Decoded 14-byte Ethernet II header. */
    uint8_t destination[6];
    uint8_t source[6];
    uint16_t ether_type;
} EthernetHeader;

typedef struct {
    /* Decoded Ethernet-address resolution protocol header. */
    uint16_t hardware_type;
    uint16_t protocol_type;
    uint8_t hardware_length;
    uint8_t protocol_length;
    uint16_t operation;
    uint8_t sender_hardware[6];
    uint8_t sender_protocol[4];
    uint8_t target_hardware[6];
    uint8_t target_protocol[4];
} ArpHeader;

typedef struct {
    /* Decoded IPv4 header and a bounded view of its payload. */
    uint8_t version;
    uint8_t ihl;
    uint8_t header_length;
    uint8_t dscp;
    uint8_t ecn;
    uint16_t total_length;
    uint16_t identification;
    uint8_t flags;
    uint16_t fragment_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t source;
    uint32_t destination;
    const uint8_t *payload;
    size_t payload_length;
} Ipv4Header;

typedef struct {
    /* Decoded TCP header fields and the transport-header length. */
    uint16_t source_port;
    uint16_t destination_port;
    uint32_t sequence;
    uint32_t acknowledgement;
    uint8_t header_length;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_pointer;
} TcpHeader;

typedef struct {
    /* Decoded UDP header fields. */
    uint16_t source_port;
    uint16_t destination_port;
    uint16_t length;
    uint16_t checksum;
} UdpHeader;

/* Parse Ethernet, ARP, and network-layer headers without I/O or allocation. */
ParseStatus parse_ethernet(const uint8_t *data, size_t length, EthernetHeader *out);
ParseStatus parse_arp(const uint8_t *data, size_t length, ArpHeader *out);
ParseStatus parse_ipv4(const uint8_t *data, size_t length, Ipv4Header *out);

/* Parse transport headers from exactly the available payload bytes. */
ParseStatus parse_tcp(const uint8_t *data, size_t length, TcpHeader *out);
ParseStatus parse_udp(const uint8_t *data, size_t length, UdpHeader *out);

/* Pure checksum and presentation helpers used by parsers and reporting. */
uint16_t internet_checksum(const uint8_t *data, size_t length);
void format_mac_address(const uint8_t address[6], char output[18]);
void format_ipv4_address(uint32_t address, char output[16]);
void format_tcp_flags(uint8_t flags, char output[32]);

/* Compatibility aliases retained for the alternate parser naming conventions. */
ParseStatus ethernet_parse(const uint8_t *data, size_t length, EthernetHeader *out);
ParseStatus arp_parse(const uint8_t *data, size_t length, ArpHeader *out);
ParseStatus ipv4_parse(const uint8_t *data, size_t length, Ipv4Header *out);
ParseStatus tcp_parse(const uint8_t *data, size_t length, TcpHeader *out);
ParseStatus udp_parse(const uint8_t *data, size_t length, UdpHeader *out);
ParseStatus parse_ethernet_header(const uint8_t *data, size_t length, EthernetHeader *out);
ParseStatus parse_arp_header(const uint8_t *data, size_t length, ArpHeader *out);
ParseStatus parse_ipv4_header(const uint8_t *data, size_t length, Ipv4Header *out);
ParseStatus parse_tcp_header(const uint8_t *data, size_t length, TcpHeader *out);
ParseStatus parse_udp_header(const uint8_t *data, size_t length, UdpHeader *out);
uint16_t checksum(const uint8_t *data, size_t length);
void mac_address_format(const uint8_t address[6], char output[18]);
void ipv4_address_format(uint32_t address, char output[16]);
void tcp_flags_format(uint8_t flags, char output[32]);

#endif

```

### lab.c

```c

#include "pcap.h"
#include "headers.h"
#include "report.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Read a 16-bit value in network/big-endian byte order. */
static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

/* Read a 32-bit value in network/big-endian byte order. */
static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

/* Read a 16-bit pcap header value in little-endian byte order. */
static uint16_t read_le16(const uint8_t *p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

/* Read a 32-bit pcap header value in little-endian byte order. */
static uint32_t read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* Select the pcap-header byte order for a 16-bit field. */
static uint16_t read_pcap16(const uint8_t *p, int little)
{
    return little ? read_le16(p) : read_be16(p);
}

/* Select the pcap-header byte order for a 32-bit field. */
static uint32_t read_pcap32(const uint8_t *p, int little)
{
    return little ? read_le32(p) : read_be32(p);
}

/* Initialize an in-memory pcap reader and validate its global header. */
PcapStatus pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length)
{
    if (reader == NULL) return PCAP_INVALID;
    memset(reader, 0, sizeof(*reader));
    if (data == NULL) return PCAP_INVALID;
    if (length < 24) return PCAP_TRUNCATED;

    /* Interpret the same magic bytes twice to infer the pcap file byte order. */
    uint32_t little_magic = read_le32(data);
    uint32_t big_magic = read_be32(data);
    if (little_magic == 0xa1b2c3d4u) {
        reader->little_endian = 1;
    } else if (big_magic == 0xa1b2c3d4u) {
        reader->little_endian = 0;
    } else {
        return PCAP_INVALID;
    }

    uint16_t major = read_pcap16(data + 4, reader->little_endian);
    uint16_t minor = read_pcap16(data + 6, reader->little_endian);
    uint32_t linktype = read_pcap32(data + 20, reader->little_endian);
    if (major != 2 || minor != 4 || linktype != 1) return PCAP_INVALID;

    reader->data = data;
    reader->length = length;
    reader->position = 24;
    reader->snaplen = read_pcap32(data + 16, reader->little_endian);
    reader->linktype = linktype;
    reader->valid = 1;
    return PCAP_OK;
}

/* Return the next bounded record, or a status for end/truncation/error. */
PcapStatus pcap_reader_next(PcapReader *reader, PcapRecord *record)
{
    if (reader == NULL || record == NULL || !reader->valid) return PCAP_INVALID;
    if (reader->position == reader->length) return PCAP_END;
    if (reader->length - reader->position < 16) return PCAP_TRUNCATED;

    const uint8_t *header = reader->data + reader->position;
    /* Never advance or expose frame bytes unless the complete captured body fits. */
    uint32_t captured = read_pcap32(header + 8, reader->little_endian);
    size_t remaining = reader->length - reader->position - 16;
    if ((size_t)captured > remaining) return PCAP_TRUNCATED;

    record->seconds = read_pcap32(header, reader->little_endian);
    record->microseconds = read_pcap32(header + 4, reader->little_endian);
    record->captured_length = captured;
    record->original_length = read_pcap32(header + 12, reader->little_endian);
    record->data = header + 16;
    reader->position += 16 + (size_t)captured;
    return PCAP_OK;
}

/* Parse the fixed 14-byte Ethernet II header without crossing the frame length. */
ParseStatus parse_ethernet(const uint8_t *data, size_t length, EthernetHeader *out)
{
    if (out == NULL) return PARSE_INVALID;
    if (data == NULL) return PARSE_INVALID;
    if (length < 14) return PARSE_TRUNCATED;
    memcpy(out->destination, data, 6);
    memcpy(out->source, data + 6, 6);
    out->ether_type = read_be16(data + 12);
    return PARSE_OK;
}

/* Parse and validate a fixed Ethernet/IPv4 ARP header. */
ParseStatus parse_arp(const uint8_t *data, size_t length, ArpHeader *out)
{
    if (out == NULL) return PARSE_INVALID;
    if (data == NULL) return PARSE_INVALID;
    if (length < 28) return PARSE_TRUNCATED;
    memset(out, 0, sizeof(*out));
    out->hardware_type = read_be16(data);
    out->protocol_type = read_be16(data + 2);
    out->hardware_length = data[4];
    out->protocol_length = data[5];
    out->operation = read_be16(data + 6);
    if (out->hardware_type != 1 || out->protocol_type != 0x0800 ||
        out->hardware_length != 6 || out->protocol_length != 4) {
        return PARSE_INVALID;
    }
    memcpy(out->sender_hardware, data + 8, 6);
    memcpy(out->sender_protocol, data + 14, 4);
    memcpy(out->target_hardware, data + 18, 6);
    memcpy(out->target_protocol, data + 24, 4);
    return PARSE_OK;
}

/* Parse an IPv4 header and provide only the payload bytes actually available. */
ParseStatus parse_ipv4(const uint8_t *data, size_t length, Ipv4Header *out)
{
    if (out == NULL) return PARSE_INVALID;
    if (data == NULL) return PARSE_INVALID;
    if (length < 20) return PARSE_TRUNCATED;
    memset(out, 0, sizeof(*out));
    out->version = (uint8_t)(data[0] >> 4);
    out->ihl = (uint8_t)(data[0] & 0x0fu);
    out->header_length = (uint8_t)(out->ihl * 4u);
    if (out->version != 4 || out->header_length < 20 ||
        (size_t)out->header_length > length) return PARSE_INVALID;

    uint16_t total = read_be16(data + 2);
    if (total < out->header_length) return PARSE_INVALID;
    out->dscp = (uint8_t)(data[1] >> 2);
    out->ecn = (uint8_t)(data[1] & 3u);
    out->total_length = total;
    out->identification = read_be16(data + 4);
    uint16_t fragment = read_be16(data + 6);
    out->flags = (uint8_t)((fragment >> 13) & 7u);
    out->fragment_offset = (uint16_t)(fragment & 0x1fffu);
    out->ttl = data[8];
    out->protocol = data[9];
    out->checksum = read_be16(data + 10);
    out->source = read_be32(data + 12);
    out->destination = read_be32(data + 16);
    /* Snaplen/truncation may leave less than total_length; expose only what exists. */
    out->payload = data + out->header_length;
    size_t payload_available = length - out->header_length;
    size_t payload_declared = (size_t)total - out->header_length;
    out->payload_length = payload_declared < payload_available ?
                          payload_declared : payload_available;
    return PARSE_OK;
}

/* Parse a TCP header and validate its variable header length. */
ParseStatus parse_tcp(const uint8_t *data, size_t length, TcpHeader *out)
{
    if (out == NULL) return PARSE_INVALID;
    if (data == NULL) return PARSE_INVALID;
    if (length < 20) return PARSE_TRUNCATED;
    memset(out, 0, sizeof(*out));
    out->source_port = read_be16(data);
    out->destination_port = read_be16(data + 2);
    out->sequence = read_be32(data + 4);
    out->acknowledgement = read_be32(data + 8);
    out->header_length = (uint8_t)((data[12] >> 4) * 4u);
    if (out->header_length < 20 || (size_t)out->header_length > length) {
        return PARSE_INVALID;
    }
    out->flags = data[13];
    out->window = read_be16(data + 14);
    out->checksum = read_be16(data + 16);
    out->urgent_pointer = read_be16(data + 18);
    return PARSE_OK;
}

/* Parse and validate the fixed eight-byte UDP header. */
ParseStatus parse_udp(const uint8_t *data, size_t length, UdpHeader *out)
{
    if (out == NULL) return PARSE_INVALID;
    if (data == NULL) return PARSE_INVALID;
    if (length < 8) return PARSE_TRUNCATED;
    memset(out, 0, sizeof(*out));
    out->source_port = read_be16(data);
    out->destination_port = read_be16(data + 2);
    out->length = read_be16(data + 4);
    out->checksum = read_be16(data + 6);
    if (out->length < 8) return PARSE_INVALID;
    return PARSE_OK;
}

/* Compute an Internet one's-complement checksum over bounded bytes. */
uint16_t internet_checksum(const uint8_t *data, size_t length)
{
    if (data == NULL) return 0;
    uint32_t sum = 0;
    while (length >= 2) {
        sum += ((uint32_t)data[0] << 8) | (uint32_t)data[1];
        data += 2;
        length -= 2;
    }
    if (length == 1) sum += (uint32_t)data[0] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu);
}

/* Format six Ethernet address bytes as lowercase colon-separated hex. */
void format_mac_address(const uint8_t address[6], char output[18])
{
    if (output == NULL) return;
    if (address == NULL) {
        output[0] = '\0';
        return;
    }
    (void)snprintf(output, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
                   address[0], address[1], address[2],
                   address[3], address[4], address[5]);
}

/* Format a network-order IPv4 integer as dotted decimal. */
void format_ipv4_address(uint32_t address, char output[16])
{
    if (output == NULL) return;
    (void)snprintf(output, 16, "%u.%u.%u.%u",
                   (unsigned)((address >> 24) & 0xffu),
                   (unsigned)((address >> 16) & 0xffu),
                   (unsigned)((address >> 8) & 0xffu),
                   (unsigned)(address & 0xffu));
}

/* Format TCP flags in FIN/SYN/RST/PSH/URG/ECE/CWR order, then ACK. */
void format_tcp_flags(uint8_t flags, char output[32])
{
    if (output == NULL) return;
    if (flags == 0) {
        (void)snprintf(output, 32, "none");
        return;
    }
    size_t n = 0;
    static const uint8_t bits[] = {0x01u, 0x02u, 0x04u, 0x08u,
                                   0x20u, 0x40u, 0x80u};
    static const char names[] = {'F', 'S', 'R', 'P', 'U', 'E', 'W'};
    for (size_t i = 0; i < sizeof(bits); ++i) {
        if ((flags & bits[i]) != 0 && n < 31) output[n++] = names[i];
    }
    if ((flags & 0x10u) != 0 && n < 31) output[n++] = '.';
    output[n] = '\0';
}

/* Compatibility aliases keep the three parser naming conventions interchangeable. */
ParseStatus ethernet_parse(const uint8_t *d, size_t l, EthernetHeader *o) { return parse_ethernet(d, l, o); }
ParseStatus arp_parse(const uint8_t *d, size_t l, ArpHeader *o) { return parse_arp(d, l, o); }
ParseStatus ipv4_parse(const uint8_t *d, size_t l, Ipv4Header *o) { return parse_ipv4(d, l, o); }
ParseStatus tcp_parse(const uint8_t *d, size_t l, TcpHeader *o) { return parse_tcp(d, l, o); }
ParseStatus udp_parse(const uint8_t *d, size_t l, UdpHeader *o) { return parse_udp(d, l, o); }
ParseStatus parse_ethernet_header(const uint8_t *d, size_t l, EthernetHeader *o) { return parse_ethernet(d, l, o); }
ParseStatus parse_arp_header(const uint8_t *d, size_t l, ArpHeader *o) { return parse_arp(d, l, o); }
ParseStatus parse_ipv4_header(const uint8_t *d, size_t l, Ipv4Header *o) { return parse_ipv4(d, l, o); }
ParseStatus parse_tcp_header(const uint8_t *d, size_t l, TcpHeader *o) { return parse_tcp(d, l, o); }
ParseStatus parse_udp_header(const uint8_t *d, size_t l, UdpHeader *o) { return parse_udp(d, l, o); }
uint16_t checksum(const uint8_t *d, size_t l) { return internet_checksum(d, l); }
void mac_address_format(const uint8_t a[6], char o[18]) { format_mac_address(a, o); }
void ipv4_address_format(uint32_t a, char o[16]) { format_ipv4_address(a, o); }
void tcp_flags_format(uint8_t f, char o[32]) { format_tcp_flags(f, o); }

/* Initialize an empty dynamic flow table. */
void flow_table_init(FlowTable *flows)
{
    if (flows != NULL) {
        flows->entries = NULL;
        flows->count = 0;
        flows->capacity = 0;
    }
}

/* Release the dynamic flow entries and reset table state. */
void flow_table_free(FlowTable *flows)
{
    if (flows == NULL) return;
    free(flows->entries);
    flows->entries = NULL;
    flows->count = 0;
    flows->capacity = 0;
}

/* Validate TCP/UDP checksum by folding in the IPv4 pseudo-header. */
static int transport_checksum_valid(const Ipv4Header *ip, const uint8_t *segment,
                                    size_t length, uint16_t checksum)
{
    /* A zero transport checksum means "not supplied" rather than invalid. */
    if (checksum == 0) return 1;
    uint32_t sum = ((uint32_t)(ip->source >> 16) & 0xffffu) +
                   ((uint32_t)ip->source & 0xffffu) +
                   ((uint32_t)(ip->destination >> 16) & 0xffffu) +
                   ((uint32_t)ip->destination & 0xffffu) +
                   (uint32_t)ip->protocol + (uint32_t)length;
    for (size_t i = 0; i + 1 < length; i += 2) {
        sum += ((uint32_t)segment[i] << 8) | (uint32_t)segment[i + 1];
    }
    if ((length & 1u) != 0) sum += (uint32_t)segment[length - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return (uint16_t)(~sum & 0xffffu) == 0;
}

/* Find a bidirectional flow or append a canonicalized flow entry. */
static FlowEntry *flow_find_or_add(FlowTable *flows, const char *protocol,
                                   uint32_t address_a, uint16_t port_a,
                                   uint32_t address_b, uint16_t port_b)
{
    if (flows == NULL) return NULL;
    /* Canonical ordering makes packets in both directions share one flow entry. */
    if (address_a > address_b ||
        (address_a == address_b && port_a > port_b)) {
        uint32_t ta = address_a;
        uint16_t tp = port_a;
        address_a = address_b;
        port_a = port_b;
        address_b = ta;
        port_b = tp;
    }
    for (size_t i = 0; i < flows->count; ++i) {
        FlowEntry *entry = &flows->entries[i];
        if (strcmp(entry->protocol, protocol) == 0 &&
            entry->address_a == address_a && entry->port_a == port_a &&
            entry->address_b == address_b && entry->port_b == port_b) {
            return entry;
        }
    }
    if (flows->count == flows->capacity) {
        size_t capacity = flows->capacity == 0 ? 8 : flows->capacity * 2;
        FlowEntry *entries = realloc(flows->entries, capacity * sizeof(*entries));
        if (entries == NULL) return NULL;
        flows->entries = entries;
        flows->capacity = capacity;
    }
    FlowEntry *entry = &flows->entries[flows->count++];
    memset(entry, 0, sizeof(*entry));
    (void)snprintf(entry->protocol, sizeof(entry->protocol), "%s", protocol);
    entry->address_a = address_a;
    entry->address_b = address_b;
    entry->port_a = port_a;
    entry->port_b = port_b;
    char address[16];
    format_ipv4_address(address_a, address);
    (void)snprintf(entry->endpoint_a, sizeof(entry->endpoint_a), "%s:%u",
                   address, (unsigned)port_a);
    format_ipv4_address(address_b, address);
    (void)snprintf(entry->endpoint_b, sizeof(entry->endpoint_b), "%s:%u",
                   address, (unsigned)port_b);
    return entry;
}

/* Walk one Ethernet frame down through ARP or IPv4/TCP/UDP and format it. */
ParseStatus decode_frame(const uint8_t *frame, size_t length,
                         uint32_t seconds, uint32_t microseconds,
                         uint32_t frame_number, FlowTable *flows,
                         FrameReport *report)
{
    if (report == NULL) return PARSE_INVALID;
    EthernetHeader ethernet;
    ParseStatus status = parse_ethernet(frame, length, &ethernet);
    if (status != PARSE_OK) {
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u malformed Ethernet",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds);
        return status;
    }

    if (ethernet.ether_type == 0x0806u) {
        ArpHeader arp;
        status = parse_arp(frame + 14, length - 14, &arp);
        if (status != PARSE_OK) {
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u malformed ARP",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds);
        } else if (arp.operation == 1u) {
            char sender[16], target[16];
            format_ipv4_address(read_be32(arp.sender_protocol), sender);
            format_ipv4_address(read_be32(arp.target_protocol), target);
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u ARP request who-has %s tell %s",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds, target, sender);
        } else if (arp.operation == 2u) {
            char sender[16], sender_mac[18];
            format_ipv4_address(read_be32(arp.sender_protocol), sender);
            format_mac_address(arp.sender_hardware, sender_mac);
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u ARP reply %s is-at %s",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds, sender, sender_mac);
        } else {
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u ARP op=%u",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds, (unsigned)arp.operation);
        }
        return status;
    }

    if (ethernet.ether_type != 0x0800u) {
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u Ethernet type=0x%04x",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds, (unsigned)ethernet.ether_type);
        return PARSE_OK;
    }

    Ipv4Header ip;
    status = parse_ipv4(frame + 14, length - 14, &ip);
    if (status != PARSE_OK) {
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u malformed IPv4",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds);
        return status;
    }

    char source[16], destination[16];
    format_ipv4_address(ip.source, source);
    format_ipv4_address(ip.destination, destination);

    /* Fragmented datagrams are not fully decodable at the TCP/UDP layer. */
    if ((ip.flags & 1u) != 0 || ip.fragment_offset != 0) {
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u IPv4 %s > %s proto=%u fragment",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds, source, destination,
                       (unsigned)ip.protocol);
        return PARSE_OK;
    }

    if (internet_checksum(frame + 14, ip.header_length) != 0) {
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u IPv4 %s > %s proto=%u bad-header-cksum",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds, source, destination,
                       (unsigned)ip.protocol);
        return PARSE_OK;
    }

    if (ip.protocol == 17u) {
        UdpHeader udp;
        status = parse_udp(ip.payload, ip.payload_length, &udp);
        if (status != PARSE_OK) {
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u malformed UDP",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds);
            return status;
        }
        /* A declared UDP length beyond captured IPv4 payload indicates malformed UDP. */
        if (ip.total_length <= (uint16_t)(length - 14u) &&
            udp.length > ip.payload_length) {
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u malformed UDP",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds);
            return PARSE_INVALID;
        }
        int udp_payload = udp.length >= 8 ?
                          (int)udp.length - 8 : 0;
        const char *checksum_text;
        if (udp.checksum == 0) {
            checksum_text = "none";
        } else if (transport_checksum_valid(&ip, ip.payload,
                                            ip.payload_length, udp.checksum)) {
            checksum_text = "ok";
        } else {
            checksum_text = "bad";
        }
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u UDP %s:%u > %s:%u len=%d cksum=%s",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds, source,
                       (unsigned)udp.source_port, destination,
                       (unsigned)udp.destination_port, udp_payload,
                       checksum_text);
        if (flows != NULL) {
            FlowEntry *flow = flow_find_or_add(
                flows, "UDP", ip.source, udp.source_port,
                ip.destination, udp.destination_port);
            if (flow != NULL) {
                flow->packets++;
                flow->bytes += (uint64_t)length;
            }
        }
        return PARSE_OK;
    }

    if (ip.protocol == 6u) {
        TcpHeader tcp;
        status = parse_tcp(ip.payload, ip.payload_length, &tcp);
        if (status != PARSE_OK) {
            (void)snprintf(report->text, sizeof(report->text),
                           "%u %u.%06u malformed TCP",
                           (unsigned)frame_number, (unsigned)seconds,
                           (unsigned)microseconds);
            return status;
        }
        char flags[32];
        format_tcp_flags(tcp.flags, flags);
        int tcp_payload = (int)ip.payload_length - (int)tcp.header_length;
        if (tcp_payload < 0) tcp_payload = 0;
        const char *checksum_text;
        if (tcp.checksum == 0) {
            checksum_text = "none";
        } else if (transport_checksum_valid(&ip, ip.payload,
                                            ip.payload_length, tcp.checksum)) {
            checksum_text = "ok";
        } else {
            checksum_text = "bad";
        }
        (void)snprintf(report->text, sizeof(report->text),
                       "%u %u.%06u TCP %s:%u > %s:%u [%s] seq=%u ack=%u win=%u len=%d cksum=%s",
                       (unsigned)frame_number, (unsigned)seconds,
                       (unsigned)microseconds, source,
                       (unsigned)tcp.source_port, destination,
                       (unsigned)tcp.destination_port, flags,
                       (unsigned)tcp.sequence, (unsigned)tcp.acknowledgement,
                       (unsigned)tcp.window, tcp_payload, checksum_text);
        if (flows != NULL) {
            FlowEntry *flow = flow_find_or_add(
                flows, "TCP", ip.source, tcp.source_port,
                ip.destination, tcp.destination_port);
            if (flow != NULL) {
                flow->packets++;
                flow->bytes += (uint64_t)length;
            }
        }
        return PARSE_OK;
    }

    (void)snprintf(report->text, sizeof(report->text),
                   "%u %u.%06u IPv4 %s > %s proto=%u",
                   (unsigned)frame_number, (unsigned)seconds,
                   (unsigned)microseconds, source, destination,
                   (unsigned)ip.protocol);
    return PARSE_OK;
}

/* Iterate an initialized in-memory reader and write frame and/or flow reports. */
static int report_capture_mode(const PcapReader *source, FILE *output,
                               int summary_only)
{
    if (source == NULL || output == NULL || !source->valid) return -1;
    PcapReader reader = *source;
    reader.position = 24;
    FlowTable flows;
    flow_table_init(&flows);

    PcapRecord record;
    uint32_t frame_number = 0;
    uint32_t first_seconds = 0;
    int have_first = 0;
    for (;;) {
        PcapStatus status = pcap_reader_next(&reader, &record);
        if (status == PCAP_END) break;
        if (status == PCAP_TRUNCATED) break;
        // Defensive fallback: a valid reader can only return OK, END, or TRUNCATED.
        // GCOVR_EXCL_START
        if (status != PCAP_OK) {
            flow_table_free(&flows);
            return -1;
        }
        // GCOVR_EXCL_STOP
        if (!have_first) {
            first_seconds = record.seconds;
            have_first = 1;
        }
        ++frame_number;
        FrameReport report;
        EthernetHeader ethernet;
        Ipv4Header ip;
        int malformed_length = 0;
        /* Detect declared IPv4 length extending beyond a complete, captured frame. */
        if (record.captured_length >= 14 &&
            parse_ethernet(record.data, record.captured_length, &ethernet) == PARSE_OK &&
            ethernet.ether_type == 0x0800u &&
            parse_ipv4(record.data + 14, record.captured_length - 14, &ip) == PARSE_OK &&
            record.captured_length == record.original_length &&
            ip.total_length > record.captured_length - 14u) {
            malformed_length = 1;
        }
        if (malformed_length) {
            (void)snprintf(report.text, sizeof(report.text),
                           "%u %u.%06u malformed IPv4",
                           (unsigned)frame_number,
                           (unsigned)(record.seconds - first_seconds),
                           (unsigned)record.microseconds);
        } else {
            (void)decode_frame(record.data, record.captured_length,
                               record.seconds - first_seconds,
                               record.microseconds, frame_number,
                               &flows, &report);
        }
        if (!summary_only) (void)fprintf(output, "%s\n", report.text);
    }

    if (flows.count != 0 && !summary_only) (void)fputc('\n', output);
    for (size_t i = 0; i < flows.count; ++i) {
        (void)fprintf(output, "%s %s <> %s packets=%u bytes=%llu\n",
                      flows.entries[i].protocol,
                      flows.entries[i].endpoint_a,
                      flows.entries[i].endpoint_b,
                      (unsigned)flows.entries[i].packets,
                      (unsigned long long)flows.entries[i].bytes);
    }
    flow_table_free(&flows);
    return 0;
}

/* Write both frame and flow reports. */
int report_capture(const PcapReader *source, FILE *output)
{
    return report_capture_mode(source, output, 0);
}

/* Initialize a pcap reader and report a complete capture supplied as bytes. */
int report_capture_bytes(const uint8_t *data, size_t length, FILE *output)
{
    PcapReader reader;
    PcapStatus status = pcap_reader_init(&reader, data, length);
    if (status != PCAP_OK) return -1;
    return report_capture(&reader, output);
}

/* Write only flow summary entries for an in-memory capture. */
int report_capture_bytes_summary(const uint8_t *data, size_t length, FILE *output)
{
    PcapReader reader;
    PcapStatus status = pcap_reader_init(&reader, data, length);
    if (status != PCAP_OK) return -1;
    return report_capture_mode(&reader, output, 1);
}

```

### main.c

```c

#include "report.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

/** Read one capture file and delegate all parsing/reporting to the report layer. */
int main(int argc, char **argv)
{
    /* main performs command-line and file I/O only; decoding remains in report.h. */
    opterr = 0;
    int summary_only = 0;
    int option;
    while ((option = getopt(argc, argv, "s")) != -1) {
        if (option == 's') {
            summary_only = 1;
        } else {
            fprintf(stderr,
                    "Usage: myapp [-s] <capture>\n"
                    "\n"
                    "  -s         print only the flow summary\n"
                    "  <capture>  a pcap file of Ethernet frames\n");
            return 1;
        }
    }
    if (optind != argc - 1) {
        fprintf(stderr,
                "Usage: myapp [-s] <capture>\n"
                "\n"
                "  -s         print only the flow summary\n"
                "  <capture>  a pcap file of Ethernet frames\n");
        return 1;
    }
    const char *capture_path = argv[optind];
    FILE *file = fopen(capture_path, "rb");
    if (file == NULL) {
        fprintf(stderr, "cannot open %s\n", capture_path);
        return 1;
    }
    /* Determine file size before one allocation and one read. */
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        fprintf(stderr, "cannot read %s\n", capture_path);
        return 1;
    }
    /* ftell supplies the byte count for the caller-owned in-memory capture. */
    long length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fclose(file);
        fprintf(stderr, "cannot read %s\n", capture_path);
        return 1;
    }
    uint8_t *bytes = malloc(length > 0 ? (size_t)length : 1);
    if (bytes == NULL) {
        fclose(file);
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    size_t got = fread(bytes, 1, (size_t)length, file);
    fclose(file);
    if (got != (size_t)length) {
        free(bytes);
        fprintf(stderr, "cannot read %s\n", capture_path);
        return 1;
    }
    int result = summary_only
        ? report_capture_bytes_summary(bytes, got, stdout)
        : report_capture_bytes(bytes, got, stdout);
    free(bytes);
    if (result != 0) {
        fprintf(stderr, "%s is not a supported Ethernet pcap file\n", capture_path);
        return 1;
    }
    return 0;
}
```

### pcap.h

```c

#ifndef PCAP_H
#define PCAP_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    /* Status values returned while initializing or advancing the reader. */
    PCAP_OK = 0,
    PCAP_END = 1,
    PCAP_TRUNCATED = 2,
    PCAP_INVALID = 3
} PcapStatus;

typedef struct {
    /* Owns no buffer; data and length describe the capture supplied by the caller. */
    const uint8_t *data;
    size_t length;
    size_t position;
    int little_endian;
    uint32_t snaplen;
    uint32_t linktype;
    int valid;
} PcapReader;

typedef struct {
    /* One pcap record header and a bounded view of the following frame bytes. */
    uint32_t seconds;
    uint32_t microseconds;
    uint32_t captured_length;
    uint32_t original_length;
    const uint8_t *data;
} PcapRecord;

/* Validate and initialize a reader over caller-owned bytes. */
PcapStatus pcap_reader_init(PcapReader *reader, const uint8_t *data, size_t length);

/* Advance to the next record and expose a bounded pointer to its frame. */
PcapStatus pcap_reader_next(PcapReader *reader, PcapRecord *record);

#endif

```

### report.h

```c

#ifndef REPORT_H
#define REPORT_H

#include "pcap.h"
#include "headers.h"

#include <stdio.h>

typedef struct {
    /* One formatted frame line produced for capture output. */
    char text[512];
} FrameReport;

typedef struct {
    /* Aggregate packet and byte statistics for one bidirectional flow. */
    char protocol[8];
    char endpoint_a[64];
    char endpoint_b[64];
    uint32_t packets;
    uint64_t bytes;
    uint32_t address_a;
    uint32_t address_b;
    uint16_t port_a;
    uint16_t port_b;
} FlowEntry;

typedef struct {
    /* Dynamically sized collection of observed flows. */
    FlowEntry *entries;
    size_t count;
    size_t capacity;
} FlowTable;

/* Decode one frame and optionally update its bidirectional flow entry. */
ParseStatus decode_frame(const uint8_t *frame, size_t length,
                         uint32_t seconds, uint32_t microseconds,
                         uint32_t frame_number, FlowTable *flows,
                         FrameReport *report);

/* Initialize/free the dynamic flow table or report a full capture to FILE. */
void flow_table_init(FlowTable *flows);
void flow_table_free(FlowTable *flows);
int report_capture(const PcapReader *reader, FILE *output);
int report_capture_bytes(const uint8_t *data, size_t length, FILE *output);
int report_capture_bytes_summary(const uint8_t *data, size_t length, FILE *output);

#endif

```

## Tests Files
### lab-test.c

```c

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "harness/unity.h"
#include "../src/headers.h"
#include "../src/pcap.h"
#include "../src/report.h"

int main_exclude(int argc, char **argv);

#define FRAME_BUFFER_SIZE 128u
#define PCAP_HEADER_SIZE 24u

void setUp(void) { }
void tearDown(void) { }

static void put_be16(uint8_t *p, uint16_t value)
{
  p[0] = (uint8_t)(value >> 8);
  p[1] = (uint8_t)value;
}

static void put_be32(uint8_t *p, uint32_t value)
{
  p[0] = (uint8_t)(value >> 24);
  p[1] = (uint8_t)(value >> 16);
  p[2] = (uint8_t)(value >> 8);
  p[3] = (uint8_t)value;
}

static uint16_t get_be16(const uint8_t *p)
{
  return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void put_file16(uint8_t *p, uint16_t value, int little_endian)
{
  if (little_endian) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
  } else {
    put_be16(p, value);
  }
}

static void put_file32(uint8_t *p, uint32_t value, int little_endian)
{
  if (little_endian) {
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
  } else {
    put_be32(p, value);
  }
}

static void make_pcap_header(uint8_t *capture, int little_endian)
{
  memset(capture, 0, PCAP_HEADER_SIZE);
  if (little_endian) {
    capture[0] = 0xd4;
    capture[1] = 0xc3;
    capture[2] = 0xb2;
    capture[3] = 0xa1;
  } else {
    capture[0] = 0xa1;
    capture[1] = 0xb2;
    capture[2] = 0xc3;
    capture[3] = 0xd4;
  }
  put_file16(capture + 4, 2, little_endian);
  put_file16(capture + 6, 4, little_endian);
  put_file32(capture + 16, 65535, little_endian);
  put_file32(capture + 20, 1, little_endian);
}

static size_t append_pcap_record(uint8_t *capture, int little_endian,
                                const uint8_t *frame, uint32_t captured_length,
                                uint32_t original_length)
{
  uint8_t *record = capture + PCAP_HEADER_SIZE;
  put_file32(record, 100, little_endian);
  put_file32(record + 4, 250000, little_endian);
  put_file32(record + 8, captured_length, little_endian);
  put_file32(record + 12, original_length, little_endian);
  if (captured_length != 0) {
    memcpy(record + 16, frame, captured_length);
  }
  return PCAP_HEADER_SIZE + 16u + (size_t)captured_length;
}

static size_t make_tcp_frame(uint8_t *frame, size_t ip_header_length,
                             size_t payload_length, uint32_t source,
                             uint32_t destination, uint16_t source_port,
                             uint16_t destination_port, uint8_t flags,
                             uint32_t sequence, uint32_t acknowledgement,
                             uint16_t window)
{
  memset(frame, 0, FRAME_BUFFER_SIZE);
  frame[12] = 0x08;
  frame[13] = 0x00;

  uint8_t *ip = frame + 14;
  ip[0] = (uint8_t)(0x40u | (uint8_t)(ip_header_length / 4u));
  put_be16(ip + 2, (uint16_t)(ip_header_length + 20u + payload_length));
  ip[8] = 64;
  ip[9] = 6;
  put_be32(ip + 12, source);
  put_be32(ip + 16, destination);
  uint8_t *tcp = ip + ip_header_length;
  put_be16(tcp, source_port);
  put_be16(tcp + 2, destination_port);
  put_be32(tcp + 4, sequence);
  put_be32(tcp + 8, acknowledgement);
  tcp[12] = 0x50;
  tcp[13] = flags;
  put_be16(tcp + 14, window);
  memset(tcp + 20, 0x42, payload_length);
  put_be16(ip + 10, internet_checksum(ip, ip_header_length));
  return 14u + ip_header_length + 20u + payload_length;
}

static void set_tcp_checksum(uint8_t *frame, size_t ip_header_length)
{
  uint8_t *ip = frame + 14;
  size_t segment_length = (size_t)get_be16(ip + 2) - ip_header_length;
  uint8_t pseudo_segment[12u + FRAME_BUFFER_SIZE] = {0};
  memcpy(pseudo_segment, ip + 12, 8);
  pseudo_segment[9] = ip[9];
  put_be16(pseudo_segment + 10, (uint16_t)segment_length);
  memcpy(pseudo_segment + 12, ip + ip_header_length, segment_length);
  put_be16(ip + ip_header_length + 16,
           internet_checksum(pseudo_segment, 12u + segment_length));
}

static void set_udp_checksum(uint8_t *frame)
{
  uint8_t *ip = frame + 14;
  size_t segment_length = (size_t)get_be16(ip + 2) - 20u;
  uint8_t pseudo_segment[12u + FRAME_BUFFER_SIZE] = {0};
  memcpy(pseudo_segment, ip + 12, 8);
  pseudo_segment[9] = ip[9];
  put_be16(pseudo_segment + 10, (uint16_t)segment_length);
  memcpy(pseudo_segment + 12, ip + 20, segment_length);
  uint16_t value = internet_checksum(pseudo_segment, 12u + segment_length);
  put_be16(ip + 20u + 6u, value == 0 ? 0xffffu : value);
}

static size_t make_udp_frame(uint8_t *frame, size_t payload_length,
                             uint32_t source, uint32_t destination,
                             uint16_t source_port, uint16_t destination_port)
{
  memset(frame, 0, FRAME_BUFFER_SIZE);
  frame[12] = 0x08;
  frame[13] = 0x00;
  uint8_t *ip = frame + 14;
  ip[0] = 0x45;
  put_be16(ip + 2, (uint16_t)(20u + 8u + payload_length));
  ip[8] = 64;
  ip[9] = 17;
  put_be32(ip + 12, source);
  put_be32(ip + 16, destination);
  uint8_t *udp = ip + 20;
  put_be16(udp, source_port);
  put_be16(udp + 2, destination_port);
  put_be16(udp + 4, (uint16_t)(8u + payload_length));
  memset(udp + 8, 0x24, payload_length);
  put_be16(ip + 10, internet_checksum(ip, 20));
  return 14u + 20u + 8u + payload_length;
}

static void make_arp_payload(uint8_t payload[28])
{
  memset(payload, 0, 28);
  put_be16(payload, 1);
  put_be16(payload + 2, 0x0800);
  payload[4] = 6;
  payload[5] = 4;
  put_be16(payload + 6, 1);
  payload[8] = 0x00;
  payload[9] = 0x11;
  payload[10] = 0x22;
  payload[11] = 0x33;
  payload[12] = 0x44;
  payload[13] = 0x55;
  payload[14] = 10;
  payload[17] = 1;
  payload[24] = 10;
  payload[27] = 2;
}

static void assert_file_output(FILE *file, const char *expected)
{
  TEST_ASSERT_NOT_NULL(file);
  if (file == NULL) return;
  TEST_ASSERT_EQUAL_INT(0, fflush(file));
  rewind(file);
  char output[1024];
  size_t length = fread(output, 1, sizeof(output) - 1u, file);
  TEST_ASSERT_FALSE(ferror(file));
  output[length] = '\0';
  TEST_ASSERT_EQUAL_STRING(expected, output);
  fclose(file);
}

static void run_main_and_assert_output(int argc, char **argv,
                                       const char *expected)
{
  /* Capture stdout temporarily so main() can be tested through Unity. */
  FILE *output = tmpfile();
  TEST_ASSERT_NOT_NULL(output);
  if (output == NULL) return;
  int saved_stdout = dup(STDOUT_FILENO);
  TEST_ASSERT_TRUE(saved_stdout >= 0);
  if (saved_stdout < 0) {
    fclose(output);
    return;
  }
  TEST_ASSERT_EQUAL_INT(0, fflush(stdout));
  TEST_ASSERT_EQUAL_INT(STDOUT_FILENO, dup2(fileno(output), STDOUT_FILENO));
  int result = main_exclude(argc, argv);
  TEST_ASSERT_EQUAL_INT(0, fflush(stdout));
  TEST_ASSERT_EQUAL_INT(STDOUT_FILENO, dup2(saved_stdout, STDOUT_FILENO));
  TEST_ASSERT_EQUAL_INT(0, close(saved_stdout));
  TEST_ASSERT_EQUAL_INT(0, result);
  assert_file_output(output, expected);
}

static void test_pcap_byte_orders(void)
{
  const uint8_t payload[] = {0xde, 0xad, 0xbe, 0xef};
  uint8_t capture[PCAP_HEADER_SIZE + 16u + sizeof(payload)];
  for (int little_endian = 0; little_endian <= 1; ++little_endian) {
    make_pcap_header(capture, little_endian);
    size_t length = append_pcap_record(capture, little_endian, payload,
                                       sizeof(payload), sizeof(payload));
    PcapReader reader;
    PcapRecord record;
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_init(&reader, capture, length));
    TEST_ASSERT_EQUAL_INT(little_endian, reader.little_endian);
    TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_next(&reader, &record));
    TEST_ASSERT_EQUAL_UINT32(100, record.seconds);
    TEST_ASSERT_EQUAL_UINT32(250000, record.microseconds);
    TEST_ASSERT_EQUAL_UINT32(sizeof(payload), record.captured_length);
    TEST_ASSERT_EQUAL_UINT32(sizeof(payload), record.original_length);
    TEST_ASSERT_EQUAL_MEMORY(payload, record.data, sizeof(payload));
    TEST_ASSERT_EQUAL(PCAP_END, pcap_reader_next(&reader, &record));
  }
}

static void test_pcap_malformed_and_truncated_files(void)
{
  uint8_t valid_header[PCAP_HEADER_SIZE];
  PcapReader reader;
  make_pcap_header(valid_header, 1);

  const uint8_t short_global_header[23] = {0};
  TEST_ASSERT_EQUAL(PCAP_TRUNCATED,
                    pcap_reader_init(&reader, short_global_header,
                                     sizeof(short_global_header)));
  TEST_ASSERT_EQUAL(PCAP_INVALID, pcap_reader_init(&reader, NULL, 24));
  TEST_ASSERT_EQUAL(PCAP_INVALID, pcap_reader_init(NULL, valid_header, 24));

  uint8_t bad_magic[PCAP_HEADER_SIZE];
  memcpy(bad_magic, valid_header, sizeof(bad_magic));
  bad_magic[0] = 0;
  TEST_ASSERT_EQUAL(PCAP_INVALID,
                    pcap_reader_init(&reader, bad_magic, sizeof(bad_magic)));

  uint8_t bad_version[PCAP_HEADER_SIZE];
  memcpy(bad_version, valid_header, sizeof(bad_version));
  put_file16(bad_version + 4, 3, 1);
  TEST_ASSERT_EQUAL(PCAP_INVALID,
                    pcap_reader_init(&reader, bad_version, sizeof(bad_version)));

  uint8_t bad_minor_version[PCAP_HEADER_SIZE];
  memcpy(bad_minor_version, valid_header, sizeof(bad_minor_version));
  put_file16(bad_minor_version + 6, 5, 1);
  TEST_ASSERT_EQUAL(PCAP_INVALID,
                    pcap_reader_init(&reader, bad_minor_version,
                                     sizeof(bad_minor_version)));

  uint8_t bad_linktype[PCAP_HEADER_SIZE];
  memcpy(bad_linktype, valid_header, sizeof(bad_linktype));
  put_file32(bad_linktype + 20, 101, 1);
  TEST_ASSERT_EQUAL(PCAP_INVALID,
                    pcap_reader_init(&reader, bad_linktype, sizeof(bad_linktype)));

  uint8_t short_record_header[PCAP_HEADER_SIZE + 15u] = {0};
  make_pcap_header(short_record_header, 1);
  TEST_ASSERT_EQUAL(PCAP_OK,
                    pcap_reader_init(&reader, short_record_header,
                                     sizeof(short_record_header)));
  PcapRecord record;
  TEST_ASSERT_EQUAL(PCAP_TRUNCATED, pcap_reader_next(&reader, &record));

  uint8_t short_record_data[PCAP_HEADER_SIZE + 16u + 3u] = {0};
  make_pcap_header(short_record_data, 1);
  put_file32(short_record_data + PCAP_HEADER_SIZE + 8u, 4, 1);
  put_file32(short_record_data + PCAP_HEADER_SIZE + 12u, 4, 1);
  TEST_ASSERT_EQUAL(PCAP_OK,
                    pcap_reader_init(&reader, short_record_data,
                                     sizeof(short_record_data)));
  TEST_ASSERT_EQUAL(PCAP_TRUNCATED, pcap_reader_next(&reader, &record));
  TEST_ASSERT_EQUAL(PCAP_INVALID, pcap_reader_next(NULL, &record));
  TEST_ASSERT_EQUAL(PCAP_INVALID, pcap_reader_next(&reader, NULL));
  PcapReader invalid_reader = {0};
  TEST_ASSERT_EQUAL(PCAP_INVALID, pcap_reader_next(&invalid_reader, &record));
}

static void test_valid_header_parsers_and_aliases(void)
{
  const uint8_t ethernet_bytes[14] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 8, 0
  };
  EthernetHeader ethernet;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ethernet(ethernet_bytes,
                                              sizeof(ethernet_bytes), &ethernet));
  TEST_ASSERT_EQUAL_UINT16(0x0800, ethernet.ether_type);
  TEST_ASSERT_EQUAL(PARSE_OK, ethernet_parse(ethernet_bytes,
                                              sizeof(ethernet_bytes), &ethernet));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ethernet_header(ethernet_bytes,
                                                    sizeof(ethernet_bytes),
                                                    &ethernet));

  uint8_t arp_bytes[28];
  make_arp_payload(arp_bytes);
  ArpHeader arp;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_arp(arp_bytes, sizeof(arp_bytes), &arp));
  TEST_ASSERT_EQUAL_UINT16(1, arp.operation);
  TEST_ASSERT_EQUAL(PARSE_OK, arp_parse(arp_bytes, sizeof(arp_bytes), &arp));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_arp_header(arp_bytes, sizeof(arp_bytes), &arp));

  uint8_t frame[FRAME_BUFFER_SIZE];
  size_t frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                       1234, 80, 0x12, 1, 2, 4096);
  Ipv4Header ip;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(frame + 14, frame_length - 14, &ip));
  TEST_ASSERT_EQUAL_UINT32(0x0a000001u, ip.source);
  TEST_ASSERT_EQUAL(PARSE_OK, ipv4_parse(frame + 14, frame_length - 14, &ip));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4_header(frame + 14,
                                                 frame_length - 14, &ip));

  TcpHeader tcp;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp(ip.payload, ip.payload_length, &tcp));
  TEST_ASSERT_EQUAL_UINT16(1234, tcp.source_port);
  TEST_ASSERT_EQUAL(PARSE_OK, tcp_parse(ip.payload, ip.payload_length, &tcp));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_tcp_header(ip.payload,
                                                ip.payload_length, &tcp));

  frame_length = make_udp_frame(frame, 2, 0x0a000001u, 0x0a000002u, 5353, 53);
  TEST_ASSERT_EQUAL(PARSE_OK, parse_ipv4(frame + 14, frame_length - 14, &ip));
  UdpHeader udp;
  TEST_ASSERT_EQUAL(PARSE_OK, parse_udp(ip.payload, ip.payload_length, &udp));
  TEST_ASSERT_EQUAL_UINT16(5353, udp.source_port);
  TEST_ASSERT_EQUAL(PARSE_OK, udp_parse(ip.payload, ip.payload_length, &udp));
  TEST_ASSERT_EQUAL(PARSE_OK, parse_udp_header(ip.payload,
                                                ip.payload_length, &udp));
}

static void test_malformed_header_parsers(void)
{
  EthernetHeader ethernet;
  const uint8_t short_ethernet[13] = {0};
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED,
                    parse_ethernet(short_ethernet, sizeof(short_ethernet), &ethernet));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ethernet(NULL, 14, &ethernet));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ethernet(short_ethernet, 14, NULL));

  uint8_t valid_arp[28];
  make_arp_payload(valid_arp);
  ArpHeader arp;
  const uint8_t short_arp[27] = {0};
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parse_arp(short_arp, sizeof(short_arp), &arp));
  uint8_t bad_hardware_type[28];
  uint8_t bad_protocol_type[28];
  uint8_t bad_hardware_length[28];
  uint8_t bad_protocol_length[28];
  memcpy(bad_hardware_type, valid_arp, 28);
  memcpy(bad_protocol_type, valid_arp, 28);
  memcpy(bad_hardware_length, valid_arp, 28);
  memcpy(bad_protocol_length, valid_arp, 28);
  bad_hardware_type[1] = 2;
  bad_protocol_type[2] = 0x86;
  bad_hardware_length[4] = 5;
  bad_protocol_length[5] = 3;
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    parse_arp(bad_hardware_type, sizeof(bad_hardware_type), &arp));
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    parse_arp(bad_protocol_type, sizeof(bad_protocol_type), &arp));
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    parse_arp(bad_hardware_length, sizeof(bad_hardware_length), &arp));
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    parse_arp(bad_protocol_length, sizeof(bad_protocol_length), &arp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_arp(NULL, 28, &arp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_arp(valid_arp, 28, NULL));

  const uint8_t short_ipv4[19] = {0};
  const uint8_t bad_ipv4_version[20] = {0x65};
  const uint8_t bad_ipv4_ihl[20] = {0x44};
  const uint8_t bad_ipv4_option_length[20] = {0x46};
  uint8_t bad_ipv4_total_length[20] = {0x45};
  put_be16(bad_ipv4_total_length + 2, 19);
  Ipv4Header ip;
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parse_ipv4(short_ipv4, sizeof(short_ipv4), &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(bad_ipv4_version, 20, &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(bad_ipv4_ihl, 20, &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(bad_ipv4_option_length, 20, &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(bad_ipv4_total_length, 20, &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(NULL, 20, &ip));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_ipv4(short_ipv4, 20, NULL));

  const uint8_t short_tcp[19] = {0};
  uint8_t bad_tcp_small_header[20] = {0};
  uint8_t bad_tcp_long_header[20] = {0};
  bad_tcp_small_header[12] = 0x40;
  bad_tcp_long_header[12] = 0x60;
  TcpHeader tcp;
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parse_tcp(short_tcp, sizeof(short_tcp), &tcp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_tcp(bad_tcp_small_header, 20, &tcp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_tcp(bad_tcp_long_header, 20, &tcp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_tcp(NULL, 20, &tcp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_tcp(short_tcp, 20, NULL));

  const uint8_t short_udp[7] = {0};
  uint8_t bad_udp_length[8] = {0};
  put_be16(bad_udp_length + 4, 7);
  UdpHeader udp;
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED, parse_udp(short_udp, sizeof(short_udp), &udp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_udp(bad_udp_length, 8, &udp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_udp(NULL, 8, &udp));
  TEST_ASSERT_EQUAL(PARSE_INVALID, parse_udp(short_udp, 8, NULL));
}

static void test_checksum_and_format_helpers(void)
{
  const uint8_t odd_bytes[] = {0x01, 0x02, 0x03};
  const uint8_t repeated_carries[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x01};
  TEST_ASSERT_EQUAL_UINT16(0xfbfd, internet_checksum(odd_bytes, sizeof(odd_bytes)));
  TEST_ASSERT_EQUAL_UINT16(0xfffe,
                           internet_checksum(repeated_carries,
                                             sizeof(repeated_carries)));
  TEST_ASSERT_EQUAL_UINT16(internet_checksum(odd_bytes, sizeof(odd_bytes)),
                           checksum(odd_bytes, sizeof(odd_bytes)));
  TEST_ASSERT_EQUAL_UINT16(0, internet_checksum(NULL, sizeof(odd_bytes)));

  const uint8_t mac[] = {0x00, 0x11, 0xaa, 0xbb, 0xcc, 0xff};
  char mac_text[18];
  format_mac_address(mac, mac_text);
  TEST_ASSERT_EQUAL_STRING("00:11:aa:bb:cc:ff", mac_text);
  mac_address_format(mac, mac_text);
  TEST_ASSERT_EQUAL_STRING("00:11:aa:bb:cc:ff", mac_text);
  format_mac_address(NULL, mac_text);
  TEST_ASSERT_EQUAL_STRING("", mac_text);
  format_mac_address(mac, NULL);

  char ip_text[16];
  format_ipv4_address(0x40e9a969u, ip_text);
  TEST_ASSERT_EQUAL_STRING("64.233.169.105", ip_text);
  ipv4_address_format(0x40e9a969u, ip_text);
  TEST_ASSERT_EQUAL_STRING("64.233.169.105", ip_text);
  format_ipv4_address(0, NULL);

  char flags[32];
  format_tcp_flags(0, flags);
  TEST_ASSERT_EQUAL_STRING("none", flags);
  format_tcp_flags(0x11u, flags);
  TEST_ASSERT_EQUAL_STRING("F.", flags);
  format_tcp_flags(0x12u, flags);
  TEST_ASSERT_EQUAL_STRING("S.", flags);
  format_tcp_flags(0xffu, flags);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", flags);
  tcp_flags_format(0x12u, flags);
  TEST_ASSERT_EQUAL_STRING("S.", flags);
  format_tcp_flags(0, NULL);
}

static void test_decode_ipv4_options_padding_and_tcp_flags(void)
{
  uint8_t frame[FRAME_BUFFER_SIZE];
  size_t frame_length = make_tcp_frame(frame, 24, 0, 0x40e9a969u, 0x44550265u,
                                       80, 49152, 0x12, 2215467233u,
                                       3127851021u, 1050);
  set_tcp_checksum(frame, 24);
  memset(frame + frame_length, 0xaa, 8);

  FrameReport report;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length + 8u, 0, 68433, 11,
                                 NULL, &report));
  TEST_ASSERT_EQUAL_STRING(
    "11 0.068433 TCP 64.233.169.105:80 > 68.85.2.101:49152 [S.] "
    "seq=2215467233 ack=3127851021 win=1050 len=0 cksum=ok",
    report.text);
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(frame, frame_length, 0, 0, 0, NULL, NULL));
}

static void test_decode_snaplen_and_tcp_checksum_status(void)
{
  uint8_t frame[FRAME_BUFFER_SIZE];
  size_t frame_length = make_tcp_frame(frame, 20, 3, 0x0a000001u, 0x0a000002u,
                                       1234, 80, 0x10, 1, 2, 4096);
  set_tcp_checksum(frame, 20);
  FrameReport report;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "cksum=ok") != NULL);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length - 1u, 0, 0, 1,
                                 NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "len=2 cksum=bad") != NULL);

  frame[14u + 20u + 16u] ^= 0x01;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "cksum=bad") != NULL);
}

static void test_decode_arp_udp_fragments_and_malformed_frames(void)
{
  uint8_t frame[FRAME_BUFFER_SIZE];
  uint8_t arp_payload[28];
  make_arp_payload(arp_payload);
  memset(frame, 0, sizeof(frame));
  frame[12] = 0x08;
  frame[13] = 0x06;
  memcpy(frame + 14, arp_payload, sizeof(arp_payload));

  FrameReport report;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, 42, 0, 0, 1, NULL, &report));
  TEST_ASSERT_EQUAL_STRING(
      "1 0.000000 ARP request who-has 10.0.0.2 tell 10.0.0.1",
      report.text);

  put_be16(arp_payload + 6, 2);
  memcpy(frame + 14, arp_payload, sizeof(arp_payload));
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, 42, 0, 0, 2, NULL, &report));
  TEST_ASSERT_EQUAL_STRING(
      "2 0.000000 ARP reply 10.0.0.1 is-at 00:11:22:33:44:55",
      report.text);

  put_be16(arp_payload + 6, 3);
  memcpy(frame + 14, arp_payload, sizeof(arp_payload));
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, 42, 0, 0, 3, NULL, &report));
  TEST_ASSERT_EQUAL_STRING("3 0.000000 ARP op=3", report.text);

  TEST_ASSERT_EQUAL(PARSE_TRUNCATED,
                    decode_frame(frame, 41, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "malformed ARP") != NULL);

  frame[12] = 0x12;
  frame[13] = 0x34;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, 42, 0, 0, 4, NULL, &report));
  TEST_ASSERT_EQUAL_STRING("4 0.000000 Ethernet type=0x1234", report.text);
  TEST_ASSERT_EQUAL(PARSE_TRUNCATED,
                    decode_frame(frame, 13, 0, 0, 4, NULL, &report));
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(NULL, 0, 0, 0, 4, NULL, &report));

  size_t frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                       1234, 80, 0x02, 1, 0, 4096);
  frame[14u + 6u] = 0x20;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 3, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "proto=6 fragment") != NULL);

  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                1234, 80, 0x02, 1, 0, 4096);
  frame[14u + 7u] = 0x01;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 4, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "proto=6 fragment") != NULL);

  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                1234, 80, 0x02, 1, 0, 4096);
  frame[14u + 10u] ^= 0x01;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 5, NULL, &report));
  TEST_ASSERT_EQUAL_STRING(
    "5 0.000000 IPv4 10.0.0.1 > 10.0.0.2 proto=6 bad-header-cksum",
    report.text);

  uint8_t malformed_ipv4[14u + 20u] = {0};
  malformed_ipv4[12] = 0x08;
  malformed_ipv4[13] = 0;
  malformed_ipv4[14] = 0x44;
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(malformed_ipv4, sizeof(malformed_ipv4),
                                 0, 0, 5, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "malformed IPv4") != NULL);

  frame_length = make_udp_frame(frame, 2, 0x0a000001u, 0x0a000002u, 5353, 53);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 3, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "cksum=none") != NULL);
  set_udp_checksum(frame);
  FlowTable udp_flows;
  flow_table_init(&udp_flows);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 3, 1,
                                 &udp_flows, &report));
  TEST_ASSERT_EQUAL_STRING(
    "1 0.000003 UDP 10.0.0.1:5353 > 10.0.0.2:53 len=2 cksum=ok",
    report.text);
  TEST_ASSERT_EQUAL_UINT32(1, udp_flows.count);
  TEST_ASSERT_EQUAL_UINT32(1, udp_flows.entries[0].packets);

  frame[14u + 20u + 6u] ^= 0x01;
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 3, 2,
                                 &udp_flows, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "cksum=bad") != NULL);
  TEST_ASSERT_EQUAL_UINT32(2, udp_flows.entries[0].packets);
  flow_table_free(&udp_flows);

  frame[14u + 9u] = 1;
  put_be16(frame + 14u + 10u, 0);
  put_be16(frame + 14u + 10u, internet_checksum(frame + 14, 20));
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "proto=1") != NULL);

  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                1234, 80, 0x02, 1, 0, 4096);
  frame[14u + 20u + 12u] = 0x40;
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "malformed TCP") != NULL);

  frame_length = make_udp_frame(frame, 0, 0x0a000001u, 0x0a000002u, 1234, 53);
  put_be16(frame + 14u + 20u + 4u, 7);
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "malformed UDP") != NULL);

  frame_length = make_udp_frame(frame, 0, 0x0a000001u, 0x0a000002u, 1234, 53);
  put_be16(frame + 14u + 20u + 4u, 12);
  TEST_ASSERT_EQUAL(PARSE_INVALID,
                    decode_frame(frame, frame_length, 0, 0, 1, NULL, &report));
  TEST_ASSERT_TRUE(strstr(report.text, "malformed UDP") != NULL);
}

static void test_bidirectional_flows_and_table_lifecycle(void)
{
  FlowTable flows;
  flow_table_init(&flows);
  TEST_ASSERT_EQUAL_UINT32(0, flows.count);
  TEST_ASSERT_EQUAL_UINT32(0, flows.capacity);

  uint8_t frame[FRAME_BUFFER_SIZE];
  FrameReport report;
  size_t frame_length = make_tcp_frame(frame, 20, 0, 0x0a000001u, 0x0a000002u,
                                       1234, 80, 0x02, 1, 0, 4096);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 1, &flows, &report));
  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000002u, 0x0a000001u,
                                80, 1234, 0x12, 2, 1, 4096);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 2, &flows, &report));
  TEST_ASSERT_EQUAL_UINT32(1, flows.count);
  TEST_ASSERT_EQUAL_UINT32(2, flows.entries[0].packets);
  TEST_ASSERT_TRUE(flows.entries[0].bytes == (uint64_t)(frame_length * 2u));
  TEST_ASSERT_EQUAL_UINT32(0x0a000001u, flows.entries[0].address_a);
  TEST_ASSERT_EQUAL_UINT32(0x0a000002u, flows.entries[0].address_b);
  TEST_ASSERT_EQUAL_STRING("10.0.0.1:1234", flows.entries[0].endpoint_a);
  TEST_ASSERT_EQUAL_STRING("10.0.0.2:80", flows.entries[0].endpoint_b);

  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000003u, 0x0a000003u,
                                80, 4000, 0x02, 3, 0, 4096);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 3, &flows, &report));
  frame_length = make_tcp_frame(frame, 20, 0, 0x0a000003u, 0x0a000003u,
                                4000, 80, 0x12, 4, 3, 4096);
  TEST_ASSERT_EQUAL(PARSE_OK,
                    decode_frame(frame, frame_length, 0, 0, 4, &flows, &report));
  TEST_ASSERT_EQUAL_UINT32(2, flows.count);
  TEST_ASSERT_EQUAL_UINT16(80, flows.entries[1].port_a);
  TEST_ASSERT_EQUAL_UINT16(4000, flows.entries[1].port_b);
  flow_table_free(&flows);
  TEST_ASSERT_EQUAL_UINT32(0, flows.count);
  TEST_ASSERT_EQUAL_UINT32(0, flows.capacity);
  TEST_ASSERT_NULL(flows.entries);
  flow_table_init(NULL);
  flow_table_free(NULL);
}

static void test_report_capture_entry_points_and_snaplen(void)
{
  uint8_t frame[FRAME_BUFFER_SIZE];
  size_t frame_length = make_tcp_frame(frame, 20, 2, 0x0a000001u, 0x0a000002u,
                                       1234, 80, 0x10, 1, 2, 4096);
  size_t captured_length = frame_length - 1u;
  uint8_t capture[PCAP_HEADER_SIZE + 16u + FRAME_BUFFER_SIZE];
  make_pcap_header(capture, 1);
  size_t capture_length = append_pcap_record(capture, 1, frame,
                                             (uint32_t)captured_length,
                                             (uint32_t)frame_length);
  PcapReader reader;
  TEST_ASSERT_EQUAL(PCAP_OK, pcap_reader_init(&reader, capture, capture_length));

  FILE *output = tmpfile();
  TEST_ASSERT_EQUAL_INT(0, report_capture(&reader, output));
  assert_file_output(output,
    "1 0.250000 TCP 10.0.0.1:1234 > 10.0.0.2:80 [.] "
    "seq=1 ack=2 win=4096 len=1 cksum=none\n\n"
    "TCP 10.0.0.1:1234 <> 10.0.0.2:80 packets=1 bytes=55\n");

  output = tmpfile();
  TEST_ASSERT_EQUAL_INT(0, report_capture_bytes(capture, capture_length, output));
  assert_file_output(output,
    "1 0.250000 TCP 10.0.0.1:1234 > 10.0.0.2:80 [.] "
    "seq=1 ack=2 win=4096 len=1 cksum=none\n\n"
    "TCP 10.0.0.1:1234 <> 10.0.0.2:80 packets=1 bytes=55\n");

  output = tmpfile();
  TEST_ASSERT_EQUAL_INT(0,
                        report_capture_bytes_summary(capture, capture_length,
                                                      output));
  assert_file_output(output,
    "TCP 10.0.0.1:1234 <> 10.0.0.2:80 packets=1 bytes=55\n");

  TEST_ASSERT_EQUAL_INT(-1, report_capture(NULL, stdout));
  TEST_ASSERT_EQUAL_INT(-1, report_capture(&reader, NULL));
  TEST_ASSERT_EQUAL_INT(-1, report_capture_bytes(NULL, 0, stdout));
  TEST_ASSERT_EQUAL_INT(-1, report_capture_bytes_summary(NULL, 0, stdout));
  PcapReader invalid_reader = {0};
  output = tmpfile();
  TEST_ASSERT_EQUAL_INT(-1, report_capture(&invalid_reader, output));
  fclose(output);
}

static void test_report_capture_both_byte_orders_and_trailing_truncation(void)
{
  const uint8_t frame[] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x12, 0x34};
  uint8_t capture[PCAP_HEADER_SIZE + 16u + sizeof(frame)];
  for (int little_endian = 0; little_endian <= 1; ++little_endian) {
    make_pcap_header(capture, little_endian);
    size_t length = append_pcap_record(capture, little_endian, frame,
                                       sizeof(frame), sizeof(frame));
    FILE *output = tmpfile();
    TEST_ASSERT_EQUAL_INT(0, report_capture_bytes(capture, length, output));
    assert_file_output(output, "1 0.250000 Ethernet type=0x1234\n");

    output = tmpfile();
    TEST_ASSERT_EQUAL_INT(0, report_capture_bytes(capture, length - 1u, output));
    assert_file_output(output, "");
  }

  uint8_t malformed_frame[FRAME_BUFFER_SIZE];
  size_t malformed_length = make_tcp_frame(
    malformed_frame, 20, 0, 0x0a000001u, 0x0a000002u, 1234, 80, 0x02, 1, 0, 4096);
  put_be16(malformed_frame + 14u + 2u, 100);
  put_be16(malformed_frame + 14u + 10u, 0);
  put_be16(malformed_frame + 14u + 10u,
           internet_checksum(malformed_frame + 14, 20));
  uint8_t malformed_capture[PCAP_HEADER_SIZE + 16u + FRAME_BUFFER_SIZE];
  make_pcap_header(malformed_capture, 1);
  size_t malformed_capture_length = append_pcap_record(
    malformed_capture, 1, malformed_frame, (uint32_t)malformed_length,
    (uint32_t)malformed_length);
  FILE *output = tmpfile();
  TEST_ASSERT_EQUAL_INT(
    0, report_capture_bytes(malformed_capture, malformed_capture_length, output));
  assert_file_output(output, "1 0.250000 malformed IPv4\n");
}

static void test_main_getopt_capture_arguments(void)
{
  /* Exercise both normal and -s argument paths with a real temporary capture. */
  char path[] = "/tmp/cs525-p4-unity-XXXXXX";
  int descriptor = mkstemp(path);
  TEST_ASSERT_TRUE(descriptor >= 0);
  if (descriptor < 0) return;

  const uint8_t frame[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x12, 0x34
  };
  uint8_t capture[PCAP_HEADER_SIZE + 16u + sizeof(frame)];
  make_pcap_header(capture, 1);
  size_t capture_length = append_pcap_record(capture, 1, frame,
                                             sizeof(frame), sizeof(frame));
  FILE *file = fdopen(descriptor, "wb");
  TEST_ASSERT_NOT_NULL(file);
  if (file == NULL) {
    close(descriptor);
    unlink(path);
    return;
  }
  size_t written = fwrite(capture, 1, capture_length, file);
  int close_status = fclose(file);
  TEST_ASSERT_EQUAL(capture_length, written);
  TEST_ASSERT_EQUAL_INT(0, close_status);

  char *default_arguments[] = {"myapp", path, NULL};
  optind = 1;
  run_main_and_assert_output(2, default_arguments,
                             "1 0.250000 Ethernet type=0x1234\n");

  char *summary_arguments[] = {"myapp", "-s", path, NULL};
  optind = 1;
  run_main_and_assert_output(3, summary_arguments, "");
  TEST_ASSERT_EQUAL_INT(0, unlink(path));
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_pcap_byte_orders);
  RUN_TEST(test_pcap_malformed_and_truncated_files);
  RUN_TEST(test_valid_header_parsers_and_aliases);
  RUN_TEST(test_malformed_header_parsers);
  RUN_TEST(test_checksum_and_format_helpers);
  RUN_TEST(test_decode_ipv4_options_padding_and_tcp_flags);
  RUN_TEST(test_decode_snaplen_and_tcp_checksum_status);
  RUN_TEST(test_decode_arp_udp_fragments_and_malformed_frames);
  RUN_TEST(test_bidirectional_flows_and_table_lifecycle);
  RUN_TEST(test_report_capture_entry_points_and_snaplen);
  RUN_TEST(test_report_capture_both_byte_orders_and_trailing_truncation);
  RUN_TEST(test_main_getopt_capture_arguments);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 11/30/2026 at 21:38:46


---

## End of Report

SHA-256 Hash of the report: 7415c513741988bac19ab532307a3c9cdb7b072e584872c1e4ef6542c4a964af

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: lmatthews321/cs525-p4
- The repository visibility is public.
- The workflow was triggered by lmatthews321
