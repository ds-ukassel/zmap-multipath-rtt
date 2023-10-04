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
#include "cachehash.h"

char **split_newlines(const char *txt, int nLines);

int count_fields(const char *line);

char **parse_csv(const char *line);

int num_lines(const char *txt);

int init_macs_hashmap(struct state_conf *conf, cachehash **mych);
