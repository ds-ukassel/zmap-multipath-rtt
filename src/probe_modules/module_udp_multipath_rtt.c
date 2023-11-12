/*
 * Zmap Copyright 2023 DE-CIX Management GmbH.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <string.h>
#include <assert.h>

#include <errno.h>

#include "../../lib/includes.h"
#include "../../lib/blocklist.h"
#include "../../lib/xalloc.h"
#include "../../lib/lockfd.h"
#include "util.h"
#include "logger.h"
#include "validate.h"
#include "probe_modules.h"
#include "packet.h"
#include "aesrand.h"
#include "state.h"
#include "module_udp.h"
//#include "cachehash.h"
#include "hashmap.h"
#include "module_icmp_echoscan_sweeproutes.h"
#include "module_udp_multipath_rtt.h"

#define MAX_UDP_PAYLOAD_LEN 65535
#define ICMP_HEADER_SIZE 8

static size_t udp_fixed_payload_len = 0;

static map_t hm = NULL;

static int num_ports;
static struct state_conf *myconf;
static int current_mac = 1;
static int probes_count;
probe_module_t module_udp_multipath_rtt;

int udp_multipath_global_initialize(struct state_conf *conf) {
	myconf = conf;
	probes_count = conf->packet_streams;
	num_ports = conf->source_port_last - conf->source_port_first + 1;
	int res = init_macs_hashmap(conf, &hm);
	if (res) {
		return EXIT_FAILURE;
	} else {
		return EXIT_SUCCESS;
	}
}

int udp_multipath_global_cleanup(UNUSED struct state_conf *zconf,
		       UNUSED struct state_send *zsend,
		       UNUSED struct state_recv *zrecv)
{
	hashmap_free(hm);
	hm = NULL;
	return EXIT_SUCCESS;
}

int udp_multipath_init_perthread(void *buf, macaddr_t *src, macaddr_t *gw, UNUSED void **arg_ptr)
{
	memset(buf, 0, MAX_PACKET_SIZE);
	struct ether_header *eth_header = (struct ether_header *)buf;
	make_eth_header(eth_header, src, gw);
	struct ip *ip_header = (struct ip *)(&eth_header[1]);
	uint16_t ip_len = htons(sizeof(struct ip) + sizeof(struct udphdr) +
				udp_fixed_payload_len);
	make_ip_header(ip_header, IPPROTO_UDP, ip_len);

	struct udphdr *udp_header = (struct udphdr *)(&ip_header[1]);
	uint16_t udp_len = sizeof(struct udphdr) + udp_fixed_payload_len;
	make_udp_header(udp_header, udp_len);

	return EXIT_SUCCESS;
}

static char *get_prefix_from_ip(ipaddr_n_t ip) {
	char *ip_str = make_ip_str(ip);
	char *last_sep = strrchr(ip_str, '.');
	size_t len = last_sep - ip_str;
	char *prefix = (char *) malloc(sizeof(char) * len + 1);
	strncpy(prefix, ip_str, len);
	prefix[len] = '\0';
	free(ip_str);
	return prefix;
}

/*
 * Compute packet payload needed to make UDP checksum correct
 * (Used to ensure Paris-style load balancing
 */
static unsigned short compute_data(unsigned short start_cksum, unsigned short target_cksum) {
	unsigned short answer = 0x0000;
	/* per RFC, if computed checksum is 0, the value 0xFFFF is transmitted */
	if (target_cksum == 0xFFFF)
		target_cksum = 0x0000;
	/* if the ones' complement of the target checksum is greater than
	 * the ones' complement of the starting checksum, use the overflow
	 * in the computation of IP/UDP checksum to keep result positive
	 */
	if (~target_cksum > ~start_cksum)
		answer = ~target_cksum - (~start_cksum);
	else
		answer = 0xFFFF - (~start_cksum) + (~target_cksum);
	return answer;
}

/**
 * Compute an IP checksum.
 *
 * @param addr Start of the data range
 * @param len Length of the data range
 * @return 2-byte long IP checksum value
 */

static u_int16_t in_cksum(u_int16_t *addr, int len) {
	int nleft = len;
	int sum = 0;
	u_int16_t *w = addr;
	u_int16_t answer = 0;

	/*
	 * Our algorithm is simple, using a 32 bit accumulator (sum), we add
	 * sequential 16 bit words to it, and at the end, fold back all the carry
	 * bits from the top 16 bits into the lower 16 bits.
	 */
	assert(addr);
	while (nleft > 1) {
		sum += *w++;
		nleft -= 2;
	}

	/* 4mop up an odd byte, if necessary */
	if (nleft == 1) {
		*(unsigned char *)(&answer) = *(unsigned char *)w;
		sum += answer;
	}
	/* 4add back carry outs from top 16 bits to low 16 bits */
	sum = (sum >> 16) + (sum & 0xffff); /* add hi 16 to low 16 */
	sum += (sum >> 16);         /* add carry */
	answer = ~sum;              /* truncate to 16 bits */
	return answer;
}

#ifndef BSD
struct ipovly {
    u_char          ih_x1;
    u_char          ih_pr;
    u_short         ih_len;
    struct in_addr  ih_src;
    struct in_addr  ih_dst;
};
#endif

static u_short  p_cksum(struct ip *ip, u_short  * data, int len) {
	static struct ipovly ipo;
	u_short sumh, sumd;
	u_long sumt;

	ipo.ih_pr = ip->ip_p;
	ipo.ih_len = htons(len);
	ipo.ih_src = ip->ip_src;
	ipo.ih_dst = ip->ip_dst;

	sumh = in_cksum((u_short  *) & ipo, sizeof(ipo));    /* pseudo ip hdr cksum */
	sumd = in_cksum((u_short  *) data, len);     /* payload data cksum */
	sumt = (sumh << 16) | (sumd);

	return ~in_cksum((u_short  *) & sumt, sizeof(sumt));
}

//5 from mac index, 7 form time_s
static inline uint16_t encode_data_to_len(long sec,
					  unsigned int mac_index) {

	if (mac_index > 32) {
		log_fatal("udp_multipath_rtt", "too many mac addresses. could not encode into 5 bit");
	}

	//mask mac_index
	uint16_t mac_index_masked = (mac_index & 0x001F) << 7;

	//take least significant 7 bits from timestamp seconds
	uint16_t seconds_masked = (uint16_t) sec & 0x0000007F;

	//concat microseconds, mac_index and checksum by bitwise OR operation to form seq_num header field
	uint16_t result = mac_index_masked | seconds_masked;
	return result;

}

//encode 4 bits from time_us, 5 from mac index, 7 form time_s
static inline uint16_t encode_data_to_sport(uint32_t tv_usec,
					    uint32_t validation) {
	//mask validation
	uint16_t val_masked = ((uint16_t )validation) & 0x0FFF;

	//mask 4 higher bits from 20 LSB of tv_usec
	uint16_t usec_masked = (uint16_t)((tv_usec & 0x000F0000) >> 4);

	//concat microseconds, mac_index and checksum by bitwise OR operation to form seq_num header field
	uint16_t result = usec_masked | val_masked;
	return result;

}

int custom_icmp_helper_validate(const struct ip *ip_hdr, uint32_t len,
			 size_t min_l4_len, struct ip **probe_pkt,
			 size_t *probe_len)
{
	// We're only equipped to handle ICMP packets at this point
	assert(ip_hdr->ip_p == IPPROTO_ICMP);

	// Several ICMP responses can be generated by hosts along the way in
	// response to a non-ICMP probe packet. These include:
	//   * Source quench (ICMP_SOURCE_QUENCH)
	//   * Destination Unreachable (ICMP_DEST_UNREACH)
	//   * Redirect (ICMP_REDIRECT)
	//   * Time exceeded (ICMP_TIME_EXCEEDED)
	// In all of these cases, the IP header and first 8 bytes of the
	// original packet are included in the responses and can be used
	// to understand where the probe packet was sent. However, only the
	// ICMP_DEST_UNREACH will allow us to compute RTT from the quote.

	// Check if the response was large enough to contain an IP header
	const uint32_t min_len = 4 * ip_hdr->ip_hl + ICMP_HEADER_SIZE +
				 sizeof(struct ip) + min_l4_len;
	if (len < min_len) {
		return PACKET_INVALID;
	}
	// Check that ICMP response is PORT UNREACHABLE
	struct icmp *icmp = (struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
	if (icmp->icmp_type != ICMP_UNREACH) {
		return PACKET_INVALID;
	}
	if (icmp->icmp_code != ICMP_UNREACH_PORT) {
		return PACKET_INVALID;
	}
	struct ip *ip_inner = (struct ip *)((char *)icmp + ICMP_HEADER_SIZE);
	size_t inner_packet_len = len - (4 * ip_hdr->ip_hl + ICMP_HEADER_SIZE);
	// Now we know the actual inner ip length, we should recheck the buffer
	// to make sure it has enough room for the application layer packet
	if (inner_packet_len < (4 * ip_inner->ip_hl + min_l4_len)) {
		return PACKET_INVALID;
	}
	// find original destination IP and check that we sent a packet
	// to that IP address
	uint32_t dest = ip_inner->ip_dst.s_addr;
	if (!blocklist_is_allowed(dest)) {
		return PACKET_INVALID;
	}
	*probe_pkt = ip_inner;
	*probe_len = inner_packet_len;
	return PACKET_VALID;
}

// Returns 0 if dst_port is outside the expected valid range, non-zero otherwise
static inline int custom_check_dst_port(uint16_t port)
{
	if (port > zconf.source_port_last || port < zconf.source_port_first) {
		return 0;
	} else {
		return 1;
	}
}


int udp_multipath_make_packet(void *buf, size_t *buf_len, ipaddr_n_t src_ip,
		    ipaddr_n_t dst_ip, port_n_t dport, uint8_t ttl,
		    uint32_t *validation, int probe_num, UNUSED void *arg)
{
	struct ether_header *eth_header = (struct ether_header *)buf;
	struct ip *ip_header = (struct ip *)(&eth_header[1]);
	struct udphdr *udp_header = (struct udphdr *)&ip_header[1];
	size_t headers_len = sizeof(struct ether_header) + sizeof(struct ip) +
			     sizeof(struct udphdr);
	int payloadlen = 2;
	unsigned char *data = (unsigned char *)&udp_header[1];

	ip_header->ip_src.s_addr = src_ip;
	ip_header->ip_dst.s_addr = dst_ip;
	ip_header->ip_ttl = ttl;

	//lookup macs for prefix
	char *prefix = get_prefix_from_ip(dst_ip);
	char **macs;
	hashmap_get(hm, prefix, (any_t *) &macs);
	if (macs == NULL) {
		log_fatal("tcp_synscan_multipath", "no macs found for target ip");
	}
	free(prefix);

	//get number of mac addresses
	int num_macs = 0;
	while (macs[num_macs] != NULL) {
		++num_macs;
	}

	//select mac address from mac address list based on probe num
	int pos = probe_num % num_macs;
	char *dst_macStr = macs[pos];

	//increase the probes counter
	if ((current_mac < num_macs) && (probe_num == (myconf->packet_streams - 1))) {
		myconf->packet_streams += probes_count;
		current_mac++;
	}

	//modify dst mac
	parse_mac(eth_header->ether_dhost, dst_macStr);

	// get send time
	struct timeval tv;
	gettimeofday(&tv, NULL);
//	log_debug("udp_multipath", "tv_usec = %i [%x]", tv.tv_usec, tv.tv_usec);

	//encode 4 bits from time_us, and validation
	udp_header->uh_sport = htons(encode_data_to_sport((uint32_t)tv.tv_usec, validation[0]));
	udp_header->uh_dport = dport;
	//encode 5 from mac index, 7 form time_s. LEN limited to 4096 (12 bits)
	payloadlen += encode_data_to_len(tv.tv_sec, pos);
//	log_debug("tcp_synscan_multipath", "len = %i [%x]", payloadlen-2, payloadlen-2);
	u_int16_t udp_len =  htons(sizeof(struct udphdr) + payloadlen);
	udp_header->len = udp_len;
	udp_header->uh_sum = 0;

	/* compute initial UDP checksum */
	memset(data, 0, 2);
	u_int16_t len = sizeof(struct udphdr) + payloadlen;
	udp_header->uh_sum = p_cksum(ip_header, (u_short *) udp_header, len);

	//encode 16 bits from time_us
	uint16_t crafted_cksum = (uint16_t) tv.tv_usec;
//	log_debug("tcp_synscan_multipath", "crafted_cksum [tv_usec] = %i", crafted_cksum);
	uint16_t crafted_data = compute_data(udp_header->uh_sum, crafted_cksum);
	memcpy(data, &crafted_data, 2);
	if (crafted_cksum == 0x0000)
		crafted_cksum = 0xFFFF;
	udp_header->uh_sum= crafted_cksum;

	//set IP packet length
	u_short packlen = sizeof(struct ip) + sizeof(struct udphdr) + payloadlen;
	ip_header->ip_len = htons(packlen);
//	ip_header->ip_off = ntohs(IP_DF);

	// checksum value must be zero when calculating packet's checksum
	ip_header->ip_sum = 0;
	ip_header->ip_sum = zmap_ip_checksum((unsigned short *)ip_header);

	// Once all probes for current IP have been sent, reset the values.
	if ((probe_num + 1) == probes_count * num_macs) {
		myconf->packet_streams = probes_count;
		current_mac = 1;
	}
	// Output the total length of the packet
	*buf_len = headers_len + payloadlen;
	return EXIT_SUCCESS;
}

void fs_add_unsuccess(fieldset_t *fs) {
	fs_add_null(fs, "sent_timestamp_ts");
	fs_add_null(fs, "sent_timestamp_us");
	fs_add_null(fs, "recv_timestamp_ts");
	fs_add_null(fs, "recv_timestamp_us");
	fs_add_null(fs, "rtt_us");
	fs_add_null(fs, "eth_sent_payload_dst");
	fs_add_constchar(fs, "classification", "udp-tampered");
	fs_add_bool(fs, "success", 0);
	fs_add_null(fs, "data");
	fs_add_null_icmp(fs);
}

void udp_multipath_process_packet(const u_char *packet, uint32_t len,
			fieldset_t *fs, UNUSED uint32_t *validation,
			struct timespec ts)
{
	struct ether_header *eth_header = (struct ether_header *) &packet[0];
	fs_add_string(fs, "ether_shost", make_eth_str(eth_header->ether_shost), 1);
	fs_add_string(fs, "ether_dhost", make_eth_str(eth_header->ether_dhost), 1);
	struct ip *ip_hdr = get_ip_header(packet, len);
	assert(ip_hdr);

	struct icmp *icmp = (struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
	struct ip *ip_inner = (struct ip *)((char *)icmp + ICMP_HEADER_SIZE);
	size_t inner_packet_len = len - (4 * ip_hdr->ip_hl + ICMP_HEADER_SIZE);

	//mask seconds
	uint32_t recv_timestamp_ts = (uint32_t) ts.tv_sec & 0x0000007F;
	//mask microseconds
	uint32_t recv_timestamp_us = (uint32_t) (ts.tv_nsec / 1000) & 0x000FFFFF;

	struct udphdr *udp = get_udp_header(ip_inner, inner_packet_len);
	int payloadlen = ntohs(udp->uh_ulen) - sizeof(struct icmp);
	fs_add_uint64(fs, "sport", ntohs(udp->uh_sport));
	fs_add_uint64(fs, "dport", ntohs(udp->uh_dport));
	fs_add_uint64(fs, "udp_pkt_size", ntohs(udp->uh_ulen));


	// parse sent time from response
	uint16_t udp_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr) - 2;

	if (udp_len > 4095){
		log_debug("udp_multipath", "quoted UDP len from %s is >4095 (%i), we can't have sent it",
			  inet_ntoa(ip_hdr->ip_src), udp_len);
		fs_add_unsuccess(fs);
	} else {

		uint32_t high_usec = ((uint32_t) (ntohs(udp->uh_sport) & 0xF000)) << 4;

		uint16_t original_sum = udp->uh_sum;
		if (payloadlen > 2)
			original_sum += (payloadlen - 2) << 16;
		if (udp->uh_sum == 0xffff) {
			original_sum = (payloadlen - 2) << 16;
		}
		uint32_t sent_timestamp_us = high_usec | (uint32_t) original_sum;
		uint32_t sent_timestamp_ts = (uint32_t) udp_len & 0x007f;

		uint32_t rtt_us = (recv_timestamp_ts - sent_timestamp_ts) * 1000000
				  + (recv_timestamp_us - sent_timestamp_us);

		int is_proxy = 0;

		//Check if a proxy is responding instead of the original host
		if (ip_hdr->ip_src.s_addr != ip_inner->ip_dst.s_addr) {
			is_proxy = 1;
		}
//		char *outter_prefix = get_prefix_from_ip(ip_hdr->ip_src.s_addr);
		// get_prefix_from_ip uses inet_ntoa internally, which demands network byte order
		char *inner_prefix = get_prefix_from_ip(ip_inner->ip_dst.s_addr);
		char **macs;
		hashmap_get(hm, inner_prefix, (any_t *) &macs);

		//select mac address from mac address list based on mac_index in ack num
		int pos = (int) ((udp_len) & 0x0F80) >> 7;
		char *dst_macStr = macs[pos];

		int num_macs = 0;
		while (macs[num_macs] != NULL) {
			++num_macs;
		}
		if (pos > (num_macs - 1)) {
			log_debug("udp_multipath", "dst %.*s has no MAC address for index %i",
				  strlen(inner_prefix), inner_prefix, pos);
			fs_add_unsuccess(fs);
		}else {
			fs_add_uint64(fs, "sent_timestamp_ts", sent_timestamp_ts);
			fs_add_uint64(fs, "sent_timestamp_us", sent_timestamp_us);
			fs_add_uint64(fs, "recv_timestamp_ts", recv_timestamp_ts);
			fs_add_uint64(fs, "recv_timestamp_us", recv_timestamp_us);
			fs_add_uint64(fs, "rtt_us", rtt_us);
			fs_add_string(fs, "eth_sent_payload_dst", dst_macStr, 0);
			if (is_proxy) {
				fs_add_constchar(fs, "classification", "icmp-proxy");
			} else {
				fs_add_constchar(fs, "classification", "icmp");
			}
			fs_add_bool(fs, "success", 1);

			fs_add_null(fs, "data");
			fs_populate_icmp_from_iphdr(ip_hdr, len, fs);
		}
		free(inner_prefix);
	}
}

int udp_multipath_validate_packet(const struct ip *ip_hdr, uint32_t len,
	UNUSED uint32_t *src_ip, UNUSED uint32_t *validation,
	UNUSED const struct port_conf *ports)
{
	if (ip_hdr->ip_p != IPPROTO_ICMP) {
		return PACKET_INVALID;
	}
	struct ip *ip_inner;
	size_t ip_inner_len;
	if (custom_icmp_helper_validate(ip_hdr, len, sizeof(struct udphdr),
				 &ip_inner,
				 &ip_inner_len) == PACKET_INVALID) {
		return PACKET_INVALID;
	}
	struct udphdr *udp = get_udp_header(ip_inner, ip_inner_len);
	// we can always check the destination port because this is the
	// original packet and wouldn't have been altered by something
	// responding on a different port
	uint16_t dport = ntohs(udp->uh_dport);
	uint16_t sport = ntohs(udp->uh_sport);

	// the validation provided is based on the ICMP header. We must compute the original based on the quoted IP/UDP
	uint32_t inner_validation[VALIDATE_BYTES /
			    sizeof(uint32_t)];
	validate_gen(ip_inner->ip_src.s_addr, ip_inner->ip_dst.s_addr,
		     udp->uh_dport,
		     (uint8_t *)inner_validation);
	uint16_t val = inner_validation[0];
	// we only use the lowest 12 bits, higher 4 belong to usec
	if ((sport & 0x0FFF) != (val & 0x0FFF)) {
		return PACKET_INVALID;
	}
	if (!custom_check_dst_port(dport)) {
		return PACKET_INVALID;
	}
	return PACKET_VALID;
}

static fielddef_t fields[] = {
    {.name = "ether_shost",
    	.type = "string",
    	.desc = "the ethernet source of the ICMP dst unreachable"},
    {.name = "ether_dhost",
    	.type = "string",
    	.desc = "the ethernet destination of the ICMP dst unreachable"},
    {.name = "sport", .type = "int", .desc = "UDP source port"},
    {.name = "dport", .type = "int", .desc = "UDP destination port"},
    {.name = "udp_pkt_size", .type = "int", .desc = "UDP packet length"},
    {.name = "sent_timestamp_ts",
	    .type = "int",
	    .desc = "timestamp of sent probe in seconds since Epoch"},
    {.name = "sent_timestamp_us",
	    .type = "int",
	    .desc = "microsecond part of sent timestamp"},
    {.name = "recv_timestamp_ts",
	    .type = "int",
	    .desc = "timestamp of receive probe in seconds since Epoch"},
    {.name = "recv_timestamp_us",
	    .type = "int",
	    .desc = "microsecond part of receive timestamp"},
    {.name = "rtt_us",
	    .type = "int",
	    .desc = "round-trip time in microseconds"},
    {.name = "eth_sent_payload_dst",
	    .type = "string",
	    .desc = "the ethernet destination read from payload"},
    CLASSIFICATION_SUCCESS_FIELDSET_FIELDS,
    {.name = "data", .type = "binary", .desc = "UDP payload"},
    ICMP_FIELDSET_FIELDS,
};

probe_module_t module_udp_multipath_rtt = {
    .name = "udp_multipath_rtt",
    .max_packet_length = 0, // set in init
    .pcap_filter = "icmp[0] == 3",
    .pcap_snaplen =
	MAX_UDP_PAYLOAD_LEN + 20 + 24, // Ether Header, IP Header with Options
    .port_args = 1,
    .thread_initialize = &udp_multipath_init_perthread,
    .global_initialize = &udp_multipath_global_initialize,
    .make_packet = &udp_multipath_make_packet,
    .print_packet = &udp_print_packet,
    .validate_packet = &udp_multipath_validate_packet,
    .process_packet = &udp_multipath_process_packet,
    .close = &udp_multipath_global_cleanup,
    .helptext = "Probe module that sends UDP packets to hosts over multiple "
		"egress intrefaces including a send timestamp to compute"
		"RTT samples",
    .fields = fields,
    .numfields = sizeof(fields) / sizeof(fields[0])};
