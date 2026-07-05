#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "myheader.h"

#define SNAP_LEN 1518
#define MAX_HTTP_DUMP 2048

struct capture_state {
    unsigned long packet_no;
};

static void print_usage(const char *program)
{
    fprintf(stderr,
            "Usage:\n"
            "  sudo %s -i <interface> [-c count]\n"
            "  %s -r <file.pcap> [-c count]\n\n"
            "Examples:\n"
            "  sudo %s -i enp0s3\n"
            "  %s -r http_sample.pcap -c 5\n",
            program, program, program, program);
}

static void print_mac(const uint8_t mac[ETHER_ADDR_LEN])
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static int starts_with(const uint8_t *data, size_t len, const char *prefix)
{
    size_t prefix_len = strlen(prefix);
    return len >= prefix_len && memcmp(data, prefix, prefix_len) == 0;
}

static int looks_like_http(const uint8_t *payload, size_t payload_len,
                           uint16_t src_port, uint16_t dst_port)
{
    static const char *methods[] = {
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ",
        "PATCH ", "CONNECT ", "TRACE ", "HTTP/"
    };

    size_t i;
    for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        if (starts_with(payload, payload_len, methods[i])) {
            return 1;
        }
    }

    return src_port == 80 || dst_port == 80 ||
           src_port == 8080 || dst_port == 8080 ||
           src_port == 8000 || dst_port == 8000;
}

static void print_http_payload(const uint8_t *payload, size_t payload_len)
{
    size_t shown = payload_len > MAX_HTTP_DUMP ? MAX_HTTP_DUMP : payload_len;
    size_t i;

    printf("HTTP Message (%zu bytes, showing %zu bytes):\n", payload_len, shown);
    for (i = 0; i < shown; i++) {
        uint8_t ch = payload[i];
        if (ch == '\r') {
            continue;
        }
        if (ch == '\n' || ch == '\t' || isprint(ch)) {
            putchar(ch);
        } else {
            putchar('.');
        }
    }
    if (shown == 0 || payload[shown - 1] != '\n') {
        putchar('\n');
    }
    if (payload_len > shown) {
        printf("... truncated ...\n");
    }
}

static void print_flags(uint8_t flags)
{
    int printed = 0;
    struct {
        uint8_t bit;
        const char *name;
    } table[] = {
        { TH_FIN, "FIN" }, { TH_SYN, "SYN" }, { TH_RST, "RST" },
        { TH_PUSH, "PSH" }, { TH_ACK, "ACK" }, { TH_URG, "URG" },
        { TH_ECE, "ECE" }, { TH_CWR, "CWR" }
    };

    size_t i;
    for (i = 0; i < sizeof(table) / sizeof(table[0]); i++) {
        if ((flags & table[i].bit) != 0) {
            printf("%s%s", printed ? "," : "", table[i].name);
            printed = 1;
        }
    }
    if (!printed) {
        printf("NONE");
    }
}

static void got_packet(uint8_t *args, const struct pcap_pkthdr *header,
                       const uint8_t *packet)
{
    struct capture_state *state = (struct capture_state *)args;
    const struct ethheader *eth;
    const struct ipheader *ip;
    const struct tcpheader *tcp;
    const uint8_t *payload;
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t ip_total_len;
    uint8_t ip_header_len;
    uint8_t tcp_header_len;
    size_t tcp_offset;
    size_t payload_offset;
    size_t captured_payload_len;
    size_t payload_len_by_ip;
    size_t payload_len;
    size_t caplen = header->caplen;
    time_t sec = header->ts.tv_sec;
    struct tm *tm_info = localtime(&sec);
    char timestamp[32] = "unknown";

    state->packet_no++;
    if (tm_info != NULL) {
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    }

    printf("\n========== Packet #%lu ==========\n", state->packet_no);
    printf("Time: %s.%06ld\n", timestamp, (long)header->ts.tv_usec);
    printf("Captured Length: %u bytes / Original Length: %u bytes\n",
           header->caplen, header->len);

    if (caplen < ETHER_HDR_LEN) {
        printf("Skipped: captured frame is shorter than Ethernet header.\n");
        return;
    }

    eth = (const struct ethheader *)packet;
    if (ntohs(eth->ether_type) != ETHER_TYPE_IP) {
        printf("Skipped: not an IPv4 packet. EtherType=0x%04x\n",
               ntohs(eth->ether_type));
        return;
    }

    printf("[Ethernet Header]\n");
    printf("  Src MAC: ");
    print_mac(eth->ether_shost);
    printf("\n  Dst MAC: ");
    print_mac(eth->ether_dhost);
    printf("\n");

    if (caplen < ETHER_HDR_LEN + IP_MIN_HDR_LEN) {
        printf("Skipped: captured frame is shorter than minimum IP header.\n");
        return;
    }

    ip = (const struct ipheader *)(packet + ETHER_HDR_LEN);
    ip_header_len = IP_HL(ip) * 4;
    ip_total_len = ntohs(ip->iph_len);

    if (IP_V(ip) != 4 || ip_header_len < IP_MIN_HDR_LEN) {
        printf("Skipped: invalid IPv4 header. version=%u ihl=%u bytes\n",
               IP_V(ip), ip_header_len);
        return;
    }
    if (caplen < ETHER_HDR_LEN + (size_t)ip_header_len) {
        printf("Skipped: captured frame is shorter than IP header length.\n");
        return;
    }
    if (ip->iph_protocol != IPPROTO_TCP) {
        printf("Skipped: not TCP. IP protocol=%u\n", ip->iph_protocol);
        return;
    }

    inet_ntop(AF_INET, &ip->iph_sourceip, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->iph_destip, dst_ip, sizeof(dst_ip));

    printf("[IP Header]\n");
    printf("  Src IP: %s\n", src_ip);
    printf("  Dst IP: %s\n", dst_ip);
    printf("  IP Header Length: %u bytes\n", ip_header_len);
    printf("  IP Total Length: %u bytes\n", ip_total_len);

    tcp_offset = ETHER_HDR_LEN + ip_header_len;
    if (caplen < tcp_offset + TCP_MIN_HDR_LEN) {
        printf("Skipped: captured frame is shorter than minimum TCP header.\n");
        return;
    }

    tcp = (const struct tcpheader *)(packet + tcp_offset);
    tcp_header_len = TH_OFF(tcp) * 4;
    if (tcp_header_len < TCP_MIN_HDR_LEN) {
        printf("Skipped: invalid TCP header length: %u bytes\n", tcp_header_len);
        return;
    }
    if (caplen < tcp_offset + tcp_header_len) {
        printf("Skipped: captured frame is shorter than TCP header length.\n");
        return;
    }
    if (ip_total_len < ip_header_len + tcp_header_len) {
        printf("Skipped: IP total length is shorter than headers.\n");
        return;
    }

    src_port = ntohs(tcp->tcp_sport);
    dst_port = ntohs(tcp->tcp_dport);

    printf("[TCP Header]\n");
    printf("  Src Port: %u\n", src_port);
    printf("  Dst Port: %u\n", dst_port);
    printf("  TCP Header Length: %u bytes\n", tcp_header_len);
    printf("  Flags: ");
    print_flags(tcp->tcp_flags);
    printf("\n");

    payload_offset = tcp_offset + tcp_header_len;
    payload = packet + payload_offset;
    payload_len_by_ip = ip_total_len - ip_header_len - tcp_header_len;
    captured_payload_len = caplen > payload_offset
                               ? caplen - payload_offset
                               : 0;
    payload_len = payload_len_by_ip < captured_payload_len
                      ? payload_len_by_ip
                      : captured_payload_len;

    printf("[Application Data]\n");
    if (payload_len == 0) {
        printf("  No TCP payload.\n");
        return;
    }
    if (!looks_like_http(payload, payload_len, src_port, dst_port)) {
        printf("  TCP payload exists (%zu bytes), but it does not look like HTTP.\n",
               payload_len);
        return;
    }
    print_http_payload(payload, payload_len);
}

int main(int argc, char *argv[])
{
    const char *interface = NULL;
    const char *pcap_file = NULL;
    int packet_count = -1;
    int i;
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = NULL;
    struct bpf_program fp;
    bpf_u_int32 net = PCAP_NETMASK_UNKNOWN;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;
    const char filter_exp[] = "ip and tcp";
    struct capture_state state = {0};

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            interface = argv[++i];
        } else if (strcmp(argv[i], "-r") == 0 && i + 1 < argc) {
            pcap_file = argv[++i];
        } else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            packet_count = atoi(argv[++i]);
            if (packet_count <= 0) {
                fprintf(stderr, "Count must be a positive integer.\n");
                return EXIT_FAILURE;
            }
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        } else {
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if ((interface == NULL && pcap_file == NULL) ||
        (interface != NULL && pcap_file != NULL)) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (interface != NULL) {
        if (pcap_lookupnet(interface, &net, &mask, errbuf) == -1) {
            fprintf(stderr, "Warning: cannot get netmask for %s: %s\n",
                    interface, errbuf);
            net = PCAP_NETMASK_UNKNOWN;
            mask = PCAP_NETMASK_UNKNOWN;
        }
        handle = pcap_open_live(interface, SNAP_LEN, 1, 1000, errbuf);
    } else {
        handle = pcap_open_offline(pcap_file, errbuf);
    }

    if (handle == NULL) {
        fprintf(stderr, "pcap_open failed: %s\n", errbuf);
        return EXIT_FAILURE;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "Only Ethernet captures are supported. datalink=%d\n",
                pcap_datalink(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, mask) == -1) {
        fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    printf("Filter: %s\n", filter_exp);
    if (interface != NULL) {
        printf("Listening on interface: %s\n", interface);
    } else {
        printf("Reading pcap file: %s\n", pcap_file);
    }

    if (pcap_loop(handle, packet_count, got_packet, (uint8_t *)&state) == -1) {
        fprintf(stderr, "pcap_loop failed: %s\n", pcap_geterr(handle));
        pcap_freecode(&fp);
        pcap_close(handle);
        return EXIT_FAILURE;
    }

    pcap_freecode(&fp);
    pcap_close(handle);
    return EXIT_SUCCESS;
}
