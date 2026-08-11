#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <poll.h>

#include <arpa/inet.h>

#include <linux/if.h>
#include <linux/if_tun.h>

#include "vpn_packet.h"
#include "vpn_crypto.h"


#define TUN_NAME        "tun0"
#define VPN_PORT        51820

#define BUFFER_SIZE     65536

/*
 * Complete encrypted VPN packet:
 *
 * VPN header
 * + nonce
 * + ciphertext
 * + authentication tag
 */
#define VPN_PACKET_MAX_SIZE \
    (VPN_HEADER_SIZE + VPN_NONCE_SIZE + \
     BUFFER_SIZE + VPN_TAG_SIZE)


static int create_tun(void)
{
    int fd;

    struct ifreq ifr;


    fd = open(
        "/dev/net/tun",
        O_RDWR
    );

    if (fd < 0) {

        perror("open /dev/net/tun");

        return -1;
    }


    memset(
        &ifr,
        0,
        sizeof(ifr)
    );


    ifr.ifr_flags =
        IFF_TUN | IFF_NO_PI;


    strncpy(
        ifr.ifr_name,
        TUN_NAME,
        IFNAMSIZ - 1
    );


    if (ioctl(
        fd,
        TUNSETIFF,
        &ifr
    ) < 0) {

        perror("ioctl(TUNSETIFF)");

        close(fd);

        return -1;
    }


    printf(
        "TUN interface: %s\n",
        ifr.ifr_name
    );


    return fd;
}


static int create_udp_socket(void)
{
    int fd;


    fd = socket(
        AF_INET,
        SOCK_DGRAM,
        0
    );


    if (fd < 0) {

        perror("socket");

        return -1;
    }


    return fd;
}


static int bind_udp(int fd)
{
    struct sockaddr_in addr;


    memset(
        &addr,
        0,
        sizeof(addr)
    );


    addr.sin_family =
        AF_INET;

    addr.sin_addr.s_addr =
        htonl(INADDR_ANY);

    addr.sin_port =
        htons(VPN_PORT);


    if (bind(
        fd,
        (struct sockaddr *)&addr,
        sizeof(addr)
    ) < 0) {

        perror("bind");

        return -1;
    }


    return 0;
}


int main(
    int argc,
    char *argv[]
)
{
    int tun_fd;
    int udp_fd;


    struct sockaddr_in peer_addr;


    /*
     * Raw IP packet.
     */
    unsigned char buffer[
        BUFFER_SIZE
    ];


    /*
     * Complete VPN packet.
     */
    unsigned char vpn_buffer[
        VPN_PACKET_MAX_SIZE
    ];


    /*
     * Plaintext output after decryption.
     */
    unsigned char plaintext[
        BUFFER_SIZE
    ];


    /*
     * AES-256 key.
     */
    unsigned char key[
        VPN_KEY_SIZE
    ];


    uint32_t tx_sequence = 0;


    /*
     * Arguments:
     *
     * ./lvpn <peer-ip> <key-file>
     */
    if (argc != 3) {

        fprintf(
            stderr,
            "Usage: %s <peer-ip> <key-file>\n",
            argv[0]
        );

        return EXIT_FAILURE;
    }


    /*
     * ==========================
     * Load key
     * ==========================
     */

    if (vpn_load_key(
        argv[2],
        key
    ) != 0) {

        fprintf(
            stderr,
            "Failed to load VPN key\n"
        );

        return EXIT_FAILURE;
    }


    printf(
        "Loaded AES-256-GCM key\n"
    );


    /*
     * ==========================
     * Create TUN
     * ==========================
     */

    tun_fd = create_tun();

    if (tun_fd < 0) {
        return EXIT_FAILURE;
    }


    /*
     * ==========================
     * Create UDP
     * ==========================
     */

    udp_fd =
        create_udp_socket();

    if (udp_fd < 0) {

        close(tun_fd);

        return EXIT_FAILURE;
    }


    /*
     * ==========================
     * Bind UDP
     * ==========================
     */

    if (bind_udp(udp_fd) < 0) {

        close(tun_fd);
        close(udp_fd);

        return EXIT_FAILURE;
    }


    /*
     * ==========================
     * Configure peer
     * ==========================
     */

    memset(
        &peer_addr,
        0,
        sizeof(peer_addr)
    );


    peer_addr.sin_family =
        AF_INET;

    peer_addr.sin_port =
        htons(VPN_PORT);


    if (inet_pton(
        AF_INET,
        argv[1],
        &peer_addr.sin_addr
    ) != 1) {

        fprintf(
            stderr,
            "Invalid peer IP: %s\n",
            argv[1]
        );

        close(tun_fd);
        close(udp_fd);

        return EXIT_FAILURE;
    }


    printf(
        "VPN peer: %s:%d\n",
        argv[1],
        VPN_PORT
    );


    printf(
        "Encryption: AES-256-GCM\n"
    );


    printf(
        "Waiting for packets...\n"
    );


    /*
     * ==========================
     * poll()
     * ==========================
     */

    struct pollfd fds[2];


    fds[0].fd =
        tun_fd;

    fds[0].events =
        POLLIN;


    fds[1].fd =
        udp_fd;

    fds[1].events =
        POLLIN;


    /*
     * ==========================
     * Main loop
     * ==========================
     */

    while (1) {

        int ret = poll(
            fds,
            2,
            -1
        );


        if (ret < 0) {

            perror("poll");

            break;
        }


        /*
         * ==================================
         * TUN → AES-GCM → UDP
         * ==================================
         */

        if (fds[0].revents & POLLIN) {

            ssize_t n =
                read(
                    tun_fd,
                    buffer,
                    sizeof(buffer)
                );


            if (n < 0) {

                perror("read(tun)");

                break;
            }


            if (n > UINT16_MAX) {

                fprintf(
                    stderr,
                    "Packet too large: %zd\n",
                    n
                );

                continue;
            }


            uint32_t sequence =
                tx_sequence++;


            /*
             * ==================================
             * Create VPN header.
             *
             * The header will be AAD.
             * It is authenticated but NOT encrypted.
             * ==================================
             */

            size_t header_size =
                vpn_header_encode(
                    vpn_buffer,
                    VPN_TYPE_DATA,
                    sequence,
                    (uint16_t)n
                );


            /*
             * ==================================
             * Generate unique random nonce.
             * ==================================
             */

            unsigned char *nonce =
                vpn_buffer +
                VPN_HEADER_SIZE;


            if (vpn_generate_nonce(
                nonce,
                VPN_NONCE_SIZE
            ) != 0) {

                fprintf(
                    stderr,
                    "Failed to generate nonce\n"
                );

                break;
            }


            /*
             * Ciphertext starts after:
             *
             * header + nonce
             */
            unsigned char *ciphertext =
                vpn_buffer +
                VPN_HEADER_SIZE +
                VPN_NONCE_SIZE;


            /*
             * Authentication tag goes
             * after ciphertext.
             */
            unsigned char *tag =
                ciphertext + n;


            /*
             * ==================================
             * AES-256-GCM encrypt.
             *
             * AAD = VPN header
             * plaintext = original IP packet
             * ==================================
             */

            if (vpn_encrypt(
                key,

                nonce,
                VPN_NONCE_SIZE,

                vpn_buffer,
                header_size,

                buffer,
                (size_t)n,

                ciphertext,

                tag
            ) != 0) {

                fprintf(
                    stderr,
                    "Encryption failed\n"
                );

                continue;
            }

            /*
             * Complete packet:
             *
             * header
             * + nonce
             * + ciphertext
             * + tag
             */

            size_t total_size =
                VPN_HEADER_SIZE +
                VPN_NONCE_SIZE +
                (size_t)n +
                VPN_TAG_SIZE;


            /*
             * ==================================
             * Send encrypted packet over UDP.
             * ==================================
             */

            ssize_t sent =
                sendto(
                    udp_fd,

                    vpn_buffer,
                    total_size,

                    0,

                    (struct sockaddr *)&peer_addr,
                    sizeof(peer_addr)
                );


            if (sent < 0) {

                perror("sendto");

                break;
            }


            printf(
                "TUN -> AES-GCM -> UDP: "
                "%zd bytes, seq=%u\n",

                n,
                sequence
            );


            printf(
                "Encrypted VPN packet: "
                "%zd bytes\n",

                sent
            );
        }


        /*
         * ==================================
         * UDP → AES-GCM → TUN
         * ==================================
         */

        if (fds[1].revents & POLLIN) {

            struct sockaddr_in sender;

            socklen_t sender_len =
                sizeof(sender);


            /*
             * Receive complete VPN packet.
             */

            ssize_t n =
                recvfrom(
                    udp_fd,

                    vpn_buffer,
                    sizeof(vpn_buffer),

                    0,

                    (struct sockaddr *)&sender,
                    &sender_len
                );


            if (n < 0) {

                perror("recvfrom");

                break;
            }


            /*
             * Minimum valid packet:
             *
             * header
             * + nonce
             * + tag
             */

            if (
                n <
                VPN_HEADER_SIZE +
                VPN_NONCE_SIZE +
                VPN_TAG_SIZE
            ) {

                fprintf(
                    stderr,
                    "VPN packet too small\n"
                );

                continue;
            }


            /*
             * ==================================
             * Decode header.
             * ==================================
             */

            uint8_t type;

            uint32_t sequence;

            uint16_t payload_len;


            int decode_result =
                vpn_header_decode(
                    vpn_buffer,
                    (size_t)n,

                    &type,
                    &sequence,
                    &payload_len
                );


            if (decode_result != 0) {

                fprintf(
                    stderr,
                    "Invalid VPN header: %d\n",
                    decode_result
                );

                continue;
            }


            /*
             * Only DATA packets are supported.
             */

            if (type != VPN_TYPE_DATA) {

                fprintf(
                    stderr,
                    "Unknown VPN packet type: %u\n",
                    type
                );

                continue;
            }


            /*
             * ==================================
             * Validate packet length.
             * ==================================
             */

            size_t expected_size =
                VPN_HEADER_SIZE +
                VPN_NONCE_SIZE +
                (size_t)payload_len +
                VPN_TAG_SIZE;


            if ((size_t)n != expected_size) {

                fprintf(
                    stderr,
                    "Invalid VPN packet length: "
                    "received=%zd expected=%zu\n",

                    n,
                    expected_size
                );

                continue;
            }


            /*
             * ==================================
             * Locate fields.
             * ==================================
             */

            unsigned char *nonce =
                vpn_buffer +
                VPN_HEADER_SIZE;


            unsigned char *ciphertext =
                vpn_buffer +
                VPN_HEADER_SIZE +
                VPN_NONCE_SIZE;


            unsigned char *tag =
                ciphertext +
                payload_len;


            /*
             * ==================================
             * AES-256-GCM decrypt.
             *
             * Header is AAD.
             *
             * If the tag doesn't match,
             * vpn_decrypt() returns failure.
             * ==================================
             */

            int plaintext_len =
                vpn_decrypt(
                    key,

                    nonce,
                    VPN_NONCE_SIZE,

                    vpn_buffer,
                    VPN_HEADER_SIZE,

                    ciphertext,
                    payload_len,

                    tag,

                    plaintext
                );


            if (plaintext_len < 0) {

                fprintf(
                    stderr,
                    "AUTHENTICATION FAILED: "
                    "seq=%u\n",

                    sequence
                );

                /*
                 * VERY IMPORTANT:
                 *
                 * Never write unauthenticated
                 * plaintext into TUN.
                 */

                continue;
            }


            /*
             * ==================================
             * Authentication succeeded.
             * ==================================
             */

            printf(
                "UDP -> AES-GCM: "
                "seq=%u payload=%d bytes\n",

                sequence,
                plaintext_len
            );


            /*
             * ==================================
             * Inject original IP packet
             * into tun0.
             * ==================================
             */

            ssize_t written =
                write(
                    tun_fd,
                    plaintext,
                    plaintext_len
                );


            if (written < 0) {

                perror("write(tun)");

                break;
            }


            if (written != plaintext_len) {

                fprintf(
                    stderr,
                    "Short TUN write: "
                    "%zd/%d bytes\n",

                    written,
                    plaintext_len
                );

                continue;
            }


            printf(
                "AUTH OK -> TUN: "
                "%zd bytes\n",

                written
            );
        }
    }


    /*
     * ==========================
     * Cleanup
     * ==========================
     */

    close(tun_fd);
    close(udp_fd);

    return EXIT_SUCCESS;
}