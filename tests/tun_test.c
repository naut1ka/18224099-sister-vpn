#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <arpa/inet.h>

#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include <linux/if.h>
#include <linux/if_tun.h>

#define BUFFER_SIZE 65536

static void print_ipv4_packet(
    const unsigned char *packet,
    ssize_t length
)
{
    if (length < 20) {
        printf("Invalid IPv4 packet\n");
        return;
    }

    uint8_t version_ihl = packet[0];

    uint8_t version = version_ihl >> 4;
    uint8_t ihl = (version_ihl & 0x0F) * 4;

    uint16_t total_length =
        ((uint16_t)packet[2] << 8) |
        packet[3];

    uint8_t ttl = packet[8];
    uint8_t protocol = packet[9];

    struct in_addr source;
    struct in_addr destination;

    memcpy(&source, &packet[12], 4);
    memcpy(&destination, &packet[16], 4);

    char source_str[INET_ADDRSTRLEN];
    char destination_str[INET_ADDRSTRLEN];

    inet_ntop(
        AF_INET,
        &source,
        source_str,
        sizeof(source_str)
    );

    inet_ntop(
        AF_INET,
        &destination,
        destination_str,
        sizeof(destination_str)
    );

    printf("\n");
    printf("=== IPv4 Packet ===\n");
    printf("Version:      %u\n", version);
    printf("Header:       %u bytes\n", ihl);
    printf("Total length: %u bytes\n", total_length);
    printf("TTL:          %u\n", ttl);
    printf("Protocol:     %u", protocol);

    switch (protocol) {
        case 1:
            printf(" (ICMP)");
            break;

        case 6:
            printf(" (TCP)");
            break;

        case 17:
            printf(" (UDP)");
            break;

        default:
            printf(" (Unknown)");
            break;
    }

    printf("\n");

    printf("Source:       %s\n", source_str);
    printf("Destination:  %s\n", destination_str);

    printf("====================\n");
}

static void print_ipv6_packet(
    const unsigned char *packet,
    ssize_t length
)
{
    if (length < 40) {
        printf("Invalid IPv6 packet\n");
        return;
    }

    uint32_t version =
        packet[0] >> 4;

    printf("\n");
    printf("=== IPv6 Packet ===\n");
    printf("Version: %u\n", version);
    printf("Length:  %zd bytes\n", length);
    printf("====================\n");
}

int main(void)
{
    int tun_fd;
    struct ifreq ifr;

    unsigned char buffer[BUFFER_SIZE];

    tun_fd = open("/dev/net/tun", O_RDWR);

    if (tun_fd < 0) {
        perror("open /dev/net/tun");
        return EXIT_FAILURE;
    }

    memset(&ifr, 0, sizeof(ifr));

    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;

    strncpy(
        ifr.ifr_name,
        "tun0",
        IFNAMSIZ - 1
    );

    if (ioctl(tun_fd, TUNSETIFF, &ifr) < 0) {
        perror("ioctl(TUNSETIFF)");
        close(tun_fd);
        return EXIT_FAILURE;
    }

    printf("TUN interface: %s\n", ifr.ifr_name);
    printf("Waiting for packets...\n");

    while (1) {

        ssize_t n = read(
            tun_fd,
            buffer,
            sizeof(buffer)
        );

        if (n < 0) {
            perror("read(tun)");
            break;
        }

        if (n == 0) {
            continue;
        }

        uint8_t version = buffer[0] >> 4;

        if (version == 4) {
            print_ipv4_packet(buffer, n);
        }
        else if (version == 6) {
            print_ipv6_packet(buffer, n);
        }
        else {
            printf(
                "Unknown IP version: %u (%zd bytes)\n",
                version,
                n
            );
        }

        fflush(stdout);
    }

    close(tun_fd);

    return EXIT_SUCCESS;
}