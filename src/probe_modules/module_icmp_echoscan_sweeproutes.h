/*
 * Zmap Copyright 2023 DE-CIX Management GmbH.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not
 * use this file except in compliance with the License. You may obtain a copy
 * of the License at http://www.apache.org/licenses/LICENSE-2.0
 */


#ifndef ZMAP_MODULE_ICMP_ECHOSCAN_SWEEPROUTES_H
#define ZMAP_MODULE_ICMP_ECHOSCAN_SWEEPROUTES_H

#endif //ZMAP_MODULE_ICMP_ECHOSCAN_SWEEPROUTES_H

#include "state.h"
#include "hashmap.h"

char **split_newlines(const char *txt, int nLines);

int count_fields(const char *line);

char **parse_csv(const char *line);

int num_lines(const char *txt);

int init_macs_hashmap(struct state_conf *conf, map_t *myhm);

// RTT in microseconds from send/receive timestamps whose seconds part has been
// truncated to the bits selected by sec_mask (e.g. 0x3F for 6 bits). The
// seconds difference is taken modulo (sec_mask + 1) so that a reply received
// after the truncated counter wrapped (e.g. sent at second 63, received at
// second 0) still yields the correct RTT. Microsecond borrow across a second
// boundary is handled by unsigned modular arithmetic.
static inline uint32_t multipath_rtt_us(uint32_t sent_s, uint32_t sent_us,
					uint32_t recv_s, uint32_t recv_us,
					uint32_t sec_mask)
{
	return ((recv_s - sent_s) & sec_mask) * 1000000u + (recv_us - sent_us);
}
