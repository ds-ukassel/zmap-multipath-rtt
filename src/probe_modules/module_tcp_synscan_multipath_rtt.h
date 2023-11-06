//
// Created by ddeandres on 10/23/2023.
//

#ifndef ZMAP_MODULE_TCP_ACKSCAN_MULTIPATH_RTT_H
#define ZMAP_MODULE_TCP_ACKSCAN_MULTIPATH_RTT_H

#endif //ZMAP_MODULE_TCP_ACKSCAN_MULTIPATH_RTT_H

int custom_check_dst_port(uint16_t port, int num_macs, int num_ports,
			  uint32_t *validation);

int custom_icmp_helper_validate(const struct ip *ip_hdr, uint32_t len,
				size_t min_l4_len, struct ip **probe_pkt,
				size_t *probe_len);
