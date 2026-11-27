#ifndef FOXHOLE_CORE_H
#define FOXHOLE_CORE_H

#include <stddef.h>
#include <stdint.h>

typedef void (*FoxholePacketWriter)(void *context, const uint8_t *packet, size_t length);

char *foxhole_ios_connect(const char *token, const char *country, const char *rules,
                          void *context, FoxholePacketWriter writer);
int32_t foxhole_ios_input_packet(const uint8_t *packet, size_t length);
char *foxhole_ios_disconnect(void);
char *foxhole_ios_status(void);
char *foxhole_ios_validate_rules(const char *rules);
char *foxhole_ios_bypass_routes(const char *rules);
char *foxhole_ios_regions(void);
char *foxhole_ios_ping_locations(void);
char *foxhole_ios_refresh_ip(void);
void foxhole_ios_free_string(char *value);

#endif
