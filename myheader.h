#ifndef MYHEADER_H
#define MYHEADER_H

#include <stdint.h>
#include <netinet/in.h>

#define ETHER_TYPE_IP 0x0800
#define ETHER_ADDR_LEN 6
#define ETHER_HDR_LEN 14
#define TCP_MIN_HDR_LEN 20
#define IP_MIN_HDR_LEN 20

struct ethheader {
    uint8_t ether_dhost[ETHER_ADDR_LEN];
    uint8_t ether_shost[ETHER_ADDR_LEN];
    uint16_t ether_type;
} __attribute__((packed));

struct ipheader {
    uint8_t iph_ver_ihl;
    uint8_t iph_tos;
    uint16_t iph_len;
    uint16_t iph_ident;
    uint16_t iph_frag;
    uint8_t iph_ttl;
    uint8_t iph_protocol;
    uint16_t iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
} __attribute__((packed));

#define IP_HL(ip) ((uint8_t)((ip)->iph_ver_ihl & 0x0f))
#define IP_V(ip) ((uint8_t)(((ip)->iph_ver_ihl >> 4) & 0x0f))

struct tcpheader {
    uint16_t tcp_sport;
    uint16_t tcp_dport;
    uint32_t tcp_seq;
    uint32_t tcp_ack;
    uint8_t tcp_offx2;
    uint8_t tcp_flags;
    uint16_t tcp_win;
    uint16_t tcp_sum;
    uint16_t tcp_urp;
} __attribute__((packed));

#define TH_OFF(th) ((uint8_t)(((th)->tcp_offx2 & 0xf0) >> 4))

#define TH_FIN 0x01
#define TH_SYN 0x02
#define TH_RST 0x04
#define TH_PUSH 0x08
#define TH_ACK 0x10
#define TH_URG 0x20
#define TH_ECE 0x40
#define TH_CWR 0x80

#endif
