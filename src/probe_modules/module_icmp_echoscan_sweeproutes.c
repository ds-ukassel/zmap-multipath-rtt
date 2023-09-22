/*
 * ZMap Copyright 2013 Regents of the University of Michigan
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */

// probe module for performing ICMP echo request (ping) scans that allows
// calculation of RTT

#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <string.h>
#include <sys/time.h>
#include <utility.h>

#include "../../lib/includes.h"
#include "probe_modules.h"
#include "../fieldset.h"
#include "packet.h"
#include "validate.h"
#include "../../lib/util.h"
#include "../../lib/hashmap.h"
#include "logger.h"
#include "../../lib/xalloc.h"
#include "../../lib/csv.h"

#define ICMP_SMALLEST_SIZE 5
#define ICMP_TIMXCEED_UNREACH_HEADER_SIZE 8

probe_module_t module_icmp_echoscan_sweeproutes;
static map_t mymap;
static char*** macs_array;

struct icmp_payload_for_rtt {
    uint32_t sent_tv_sec;
    uint32_t sent_tv_usec;
    ipaddr_n_t dst;
    uint8_t ether_dhost[6];	/* destination eth addr	*/
};

int line_length(char** line){
    int l = 0;
    for(int i=0;line[i] != (void *)0; i+=1){
        l += 1;
    }
    return l;
}

int icmp_echoscan_global_initialize(struct state_conf *conf)
{
    char *args;

    mymap = hashmap_new();

    FILE *file;

    if (!(conf->probe_args && strlen(conf->probe_args) > 0))
        return (0);

    args = strdup(conf->probe_args);
    if (!args)
        exit(1);

    // open route file
    file = fopen(args, "rb");
    if (!file) {
        free(args);
        log_fatal("udp", "could not open route data file '%s'\n",
                  args);

    }

    //read file containing <IP Address>, <MAC 1>, ... , <MAC N>

    /* Get size of file for memory allocation */
    fseek(file, 0, SEEK_END);
    long size = ftell(file);
    fseek(file, 0, SEEK_SET);

    /* Allocate memory to the array */
    char *routes_csv = (char*)xmalloc(size*sizeof(char));
    fread(routes_csv, 1, size, file);
    fclose(file);

    //get lines from raw csv
    char **lines = split_on_unescaped_newlines(routes_csv);
    int nLines = num_lines(routes_csv);

    //////////////////////////////
    /// parse csv into 2d-array //
    //////////////////////////////

    //allocate memory for 2d array representation of the csv
    char ***parsed = xmalloc(nLines * sizeof(char **));

    for(int i=0; i < nLines; i+=1){
        parsed[i] = xmalloc(count_fields(lines[i])*sizeof(char*));
        parsed[i] = parse_csv(lines[i]);
    }
    xfree(routes_csv);
    macs_array = xmalloc(nLines * sizeof(char **));
    for(int line=0; line<nLines;line+=1){
        int len = line_length(parsed[line]);
        macs_array[line] = xmalloc(len * sizeof(char*));
        for(int column=1;column<len;column+=1){
            macs_array[line][column-1] = parsed[line][column];
        }
        macs_array[line][len-1] = NULL;

        hashmap_put(mymap, parsed[line][0], macs_array[line]);
    }

    free(args);
    free(parsed);
    return EXIT_SUCCESS;
}

static int icmp_echo_init_perthread(void *buf, macaddr_t *src, macaddr_t *gw,
				    UNUSED void **arg_ptr)
{
    //reserve space for buffer
    memset(buf, 0, MAX_PACKET_SIZE);

    //write ethernet header to buffer with src and dst mac
    struct ether_header *eth_header = (struct ether_header *)buf;
    make_eth_header(eth_header, src, gw);

    // write ip and icmp header to buffer
    struct ip *ip_header = (struct ip *)(&eth_header[1]);
    uint16_t len = htons(sizeof(struct ip) + sizeof(struct icmp) - 8);
    make_ip_header(ip_header, IPPROTO_ICMP, len);

    struct icmp *icmp_header = (struct icmp *)(&ip_header[1]);
    make_icmp_header(icmp_header);

    return EXIT_SUCCESS;
}


static int icmp_echo_make_packet(void *buf, size_t *buf_len, ipaddr_n_t src_ip,
				 ipaddr_n_t dst_ip, UNUSED port_n_t dport,
				 uint8_t ttl, uint32_t *validation,
				 UNUSED int probe_num, UNUSED void *arg)
{
    struct ether_header *eth_header = (struct ether_header *)buf;
    struct ip *ip_header = (struct ip *)(&eth_header[1]);
    struct icmp *icmp_header = (struct icmp *)(&ip_header[1]);
    struct icmp_payload_for_rtt *payload =
	(struct icmp_payload_for_rtt *)(((char *)icmp_header) + 8);

    //lookup mac addresses
    char** macs;
    //lookup macs for prefix
    char* ip_str = make_ip_str(dst_ip);
    char* last_sep = strrchr(ip_str, '.');
    size_t len = last_sep - ip_str;
    char* prefix = (char*)malloc(sizeof(char)*len+1);
    strncpy(prefix, ip_str, len);
    prefix[len] = '\0';
    hashmap_get(mymap, prefix, (any_t *)&macs);
    free(ip_str);
    free(prefix);
    int num_macs = line_length(macs);

    //select mac address from mac address list based on probe num
    int pos = probe_num % num_macs;
    char* dst_macStr = macs[pos];
    int limit_probes = 30;
    if(probe_num >= (num_macs * limit_probes-1)){  //maximum 30 probes per path
        probe_num = 10000;         // if the current probe num is larger then the num_probes arg from the starting command, zmap will continue with the next ip address
    }

    //modify dst mac
    parse_mac(eth_header->ether_dhost, dst_macStr);
    //put dst mac into payload
    parse_mac(payload->ether_dhost, dst_macStr);

    uint16_t icmp_idnum = validation[1] & 0xFFFF;
    uint16_t icmp_seqnum = validation[2] & 0xFFFF;
    struct timeval tv;

    ip_header->ip_src.s_addr = src_ip;
    ip_header->ip_dst.s_addr = dst_ip;
    ip_header->ip_ttl = ttl;

    icmp_header->icmp_id = icmp_idnum;
    icmp_header->icmp_seq = icmp_seqnum;

    gettimeofday(&tv, NULL);
    payload->sent_tv_sec = tv.tv_sec;
    payload->sent_tv_usec = tv.tv_usec;
    payload->dst = dst_ip;

    icmp_header->icmp_cksum = 0;
    icmp_header->icmp_cksum =
	icmp_checksum((unsigned short *)icmp_header, sizeof(struct icmp));

    // Update the IP and UDP headers to match the new payload length
    size_t ip_len = sizeof(struct ip) + ICMP_MINLEN +
		    sizeof(struct icmp_payload_for_rtt);
    ip_header->ip_len = htons(ip_len);

    ip_header->ip_sum = 0;
    ip_header->ip_sum = zmap_ip_checksum((unsigned short *)ip_header);

    *buf_len = ip_len + sizeof(struct ether_header);
    return EXIT_SUCCESS;
}

static void icmp_echo_print_packet(FILE *fp, void *packet)
{
    struct ether_header *ethh = (struct ether_header *)packet;
    struct ip *iph = (struct ip *)&ethh[1];
    struct icmp *icmp_header = (struct icmp *)(&iph[1]);

    fprintf(fp,
            "icmp { type: %u | code: %u "
            "| checksum: %#04X | id: %u | seq: %u }\n",
            icmp_header->icmp_type, icmp_header->icmp_code,
            ntohs(icmp_header->icmp_cksum), ntohs(icmp_header->icmp_id),
            ntohs(icmp_header->icmp_seq));
    fprintf_ip_header(fp, iph);
    fprintf_eth_header(fp, ethh);
    fprintf(fp, PRINT_PACKET_SEP);
}

static int icmp_validate_packet(const struct ip *ip_hdr, uint32_t len,
				uint32_t *src_ip, uint32_t *validation,
				UNUSED const struct port_conf *ports)
{
    if (ip_hdr->ip_p != IPPROTO_ICMP) {
        return 0;
    }
    if (((uint32_t)4 * ip_hdr->ip_hl + ICMP_SMALLEST_SIZE) > len) {
        // buffer not large enough to contain expected icmp header
        return 0;
    }
    struct icmp *icmp_h =
            (struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
    uint16_t icmp_idnum = icmp_h->icmp_id;
    uint16_t icmp_seqnum = icmp_h->icmp_seq;
    // ICMP validation is tricky: for some packet types, we must look inside
    // the payload
    if (icmp_h->icmp_type == ICMP_TIMXCEED ||
        icmp_h->icmp_type == ICMP_UNREACH) {
        // Should have 16B TimeExceeded/Dest_Unreachable header +
        // original IP header + 1st 8B of original ICMP frame
        if ((4 * ip_hdr->ip_hl + ICMP_TIMXCEED_UNREACH_HEADER_SIZE +
             sizeof(struct ip)) > len) {
            return 0;
        }
        struct ip *ip_inner = (struct ip *)((char *)icmp_h + 8);
        if (((uint32_t)4 * ip_hdr->ip_hl +
             ICMP_TIMXCEED_UNREACH_HEADER_SIZE + 4 * ip_inner->ip_hl +
             8 /*1st 8 bytes of original*/) > len) {
            return 0;
        }
        struct icmp *icmp_inner =
                (struct icmp *)((char *)ip_inner + 4 * ip_hdr->ip_hl);
        // Regenerate validation and icmp id based off inner payload
        icmp_idnum = icmp_inner->icmp_id;
        icmp_seqnum = icmp_inner->icmp_seq;
        *src_ip = ip_inner->ip_dst.s_addr;
        validate_gen(ip_hdr->ip_dst.s_addr, ip_inner->ip_dst.s_addr, 0,
                     (uint8_t *)validation);
    }
    // validate icmp id and seqnum
    if (icmp_idnum != (validation[1] & 0xFFFF)) {
        return 0;
    }
    if (icmp_seqnum != (validation[2] & 0xFFFF)) {
        return 0;
    }

    return 1;
}

static void icmp_echo_process_packet(const u_char *packet, UNUSED uint32_t len,
				     fieldset_t *fs,
				     UNUSED uint32_t *validation,
				     UNUSED struct timespec ts)
{
    struct ip *ip_hdr = (struct ip *)&packet[sizeof(struct ether_header)];
    struct icmp *icmp_hdr =
	(struct icmp *)((char *)ip_hdr + 4 * ip_hdr->ip_hl);
    fs_add_uint64(fs, "type", icmp_hdr->icmp_type);
    fs_add_uint64(fs, "code", icmp_hdr->icmp_code);
    fs_add_uint64(fs, "icmp_id", ntohs(icmp_hdr->icmp_id));
    fs_add_uint64(fs, "seq", ntohs(icmp_hdr->icmp_seq));

    struct icmp_payload_for_rtt *payload =
	(struct icmp_payload_for_rtt *)(((char *)icmp_hdr) + 8);

    struct ether_header *eth_header = (struct ether_header *) &packet[0];
    fs_add_string(fs, "eth_sent_payload_dst", make_eth_str(payload->ether_dhost), 1);
    fs_add_string(fs, "ether_shost", make_eth_str(eth_header->ether_shost), 1);
    fs_add_string(fs, "ether_dhost", make_eth_str(eth_header->ether_dhost), 1);

    uint64_t sent_timestamp_ts = (uint64_t)payload->sent_tv_sec;
    uint64_t sent_timestamp_us = (uint64_t)payload->sent_tv_usec;
    uint64_t recv_timestamp_ts = (uint64_t)ts.tv_sec;
    uint64_t recv_timestamp_us = (uint64_t)ts.tv_nsec / 1000;
    uint64_t rtt_us = (recv_timestamp_ts * 1000000 + recv_timestamp_us) -
		      (sent_timestamp_ts * 1000000 + sent_timestamp_us);

    fs_add_uint64(fs, "sent_timestamp_ts", sent_timestamp_ts);
    fs_add_uint64(fs, "sent_timestamp_us", sent_timestamp_us);
    fs_add_uint64(fs, "recv_timestamp_ts", recv_timestamp_ts);
    fs_add_uint64(fs, "recv_timestamp_us", recv_timestamp_us);
    fs_add_uint64(fs, "rtt_us", rtt_us);
    fs_add_uint64(fs, "dst_raw", (uint64_t)payload->dst);

    switch (icmp_hdr->icmp_type) {
    case ICMP_ECHOREPLY:
	fs_add_string(fs, "classification", (char *)"echoreply", 0);
	fs_add_uint64(fs, "success", 1);
	break;
    case ICMP_UNREACH:
	fs_add_string(fs, "classification", (char *)"unreach", 0);
	fs_add_uint64(fs, "success", 0);
	break;
    case ICMP_SOURCEQUENCH:
	fs_add_string(fs, "classification", (char *)"sourcequench", 0);
	fs_add_uint64(fs, "success", 0);
	break;
    case ICMP_REDIRECT:
	fs_add_string(fs, "classification", (char *)"redirect", 0);
	fs_add_uint64(fs, "success", 0);
	break;
    case ICMP_TIMXCEED:
	fs_add_string(fs, "classification", (char *)"timxceed", 0);
	fs_add_uint64(fs, "success", 0);
	break;
    default:
	fs_add_string(fs, "classification", (char *)"other", 0);
	fs_add_uint64(fs, "success", 0);
	break;
    }
}

static fielddef_t fields[] = {
    {.name = "eth_sent_payload_dst",
     .type = "string",
     .desc = "the ethernet destination read from payload"},
    {.name = "ether_shost",
     .type = "string",
     .desc = "the ethernet source of the echo reply"},
    {.name = "ether_dhost",
     .type = "string",
     .desc = "the ethernet destination of the echo reply"},
    {.name = "type", .type = "int", .desc = "icmp message type"},
    {.name = "code", .type = "int", .desc = "icmp message sub type code"},
    {.name = "icmp_id", .type = "int", .desc = "icmp id number"},
    {.name = "seq", .type = "int", .desc = "icmp sequence number"},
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
    {.name = "dst_raw",
     .type = "int",
     .desc = "raw destination IP address of sent probe"},
    {.name = "classification",
     .type = "string",
     .desc = "probe module classification"},
    {.name = "success",
     .type = "bool",
     .desc = "did probe module classify response as success"}};


probe_module_t module_icmp_echoscan_sweeproutes = {
        .name = "icmp_echoscan_sweeproutes",
        .max_packet_length = sizeof(struct ether_header) + sizeof(struct ip) + sizeof(struct icmp)
                         + sizeof(struct icmp_payload_for_rtt),
        .pcap_filter = "icmp and icmp[0]!=8",
        .pcap_snaplen = 96,
        .port_args = 0,
        .global_initialize = &icmp_echoscan_global_initialize,
        .thread_initialize = &icmp_echo_init_perthread,
        .make_packet = &icmp_echo_make_packet,
        .print_packet = &icmp_echo_print_packet,
        .process_packet = &icmp_echo_process_packet,
        .validate_packet = &icmp_validate_packet,
        .close = NULL,
        .output_type = OUTPUT_TYPE_STATIC,
        .fields = fields,
        .numfields = 15};
