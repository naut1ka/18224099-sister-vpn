#ifndef VPN_PACKET_H
#define VPN_PACKET_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <arpa/inet.h>

#include "vpn_crypto.h"


#define VPN_MAGIC          0x5650
#define VPN_VERSION        1

#define VPN_TYPE_DATA      1

/*
 * Header:
 *
 * 0       2       Magic
 * 2       1       Version
 * 3       1       Type
 * 4       4       Sequence
 * 8       2       Payload length
 *
 * Total = 10 bytes
 */
#define VPN_HEADER_SIZE    10


/*
 * Encode VPN header.
 */
static inline size_t vpn_header_encode(
    unsigned char *buffer,
    uint8_t type,
    uint32_t sequence,
    uint16_t payload_len
)
{
    uint16_t magic = htons(VPN_MAGIC);
    uint32_t seq = htonl(sequence);
    uint16_t len = htons(payload_len);

    memcpy(
        buffer + 0,
        &magic,
        2
    );

    buffer[2] = VPN_VERSION;

    buffer[3] = type;

    memcpy(
        buffer + 4,
        &seq,
        4
    );

    memcpy(
        buffer + 8,
        &len,
        2
    );

    return VPN_HEADER_SIZE;
}


/*
 * Decode VPN header.
 */
static inline int vpn_header_decode(
    const unsigned char *buffer,
    size_t buffer_len,
    uint8_t *type,
    uint32_t *sequence,
    uint16_t *payload_len
)
{
    if (buffer_len < VPN_HEADER_SIZE) {
        return -1;
    }


    uint16_t magic;
    uint32_t seq;
    uint16_t len;


    memcpy(
        &magic,
        buffer + 0,
        2
    );

    memcpy(
        &seq,
        buffer + 4,
        4
    );

    memcpy(
        &len,
        buffer + 8,
        2
    );


    magic = ntohs(magic);
    seq = ntohl(seq);
    len = ntohs(len);


    if (magic != VPN_MAGIC) {
        return -2;
    }


    if (buffer[2] != VPN_VERSION) {
        return -3;
    }


    *type = buffer[3];
    *sequence = seq;
    *payload_len = len;


    return 0;
}

#endif