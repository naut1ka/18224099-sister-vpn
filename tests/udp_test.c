#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#define VPN_PORT 51820
#define BUFFER_SIZE 65536

int main(int argc, char *argv[])
{
    int sock_fd;
    struct sockaddr_in local_addr;

    char buffer[BUFFER_SIZE];

    if (argc != 2) {
        fprintf(stderr, "Usage: %s <server|client>\n", argv[0]);
        return EXIT_FAILURE;
    }

    /*
     * Create UDP socket.
     */
    sock_fd = socket(
        AF_INET,
        SOCK_DGRAM,
        0
    );

    if (sock_fd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }

    if (strcmp(argv[1], "server") == 0) {

        /*
         * Server listens on all local IPv4 addresses.
         */
        memset(&local_addr, 0, sizeof(local_addr));

        local_addr.sin_family = AF_INET;
        local_addr.sin_addr.s_addr = htonl(INADDR_ANY);
        local_addr.sin_port = htons(VPN_PORT);

        if (bind(
            sock_fd,
            (struct sockaddr *)&local_addr,
            sizeof(local_addr)
        ) < 0) {
            perror("bind");
            close(sock_fd);
            return EXIT_FAILURE;
        }

        printf("UDP server listening on port %d...\n", VPN_PORT);

        while (1) {

            struct sockaddr_in client_addr;
            socklen_t client_len = sizeof(client_addr);

            ssize_t n = recvfrom(
                sock_fd,
                buffer,
                sizeof(buffer) - 1,
                0,
                (struct sockaddr *)&client_addr,
                &client_len
            );

            if (n < 0) {
                perror("recvfrom");
                break;
            }

            buffer[n] = '\0';

            printf(
                "Received %zd bytes from %s:%d\n",
                n,
                inet_ntoa(client_addr.sin_addr),
                ntohs(client_addr.sin_port)
            );

            printf("Message: %s\n", buffer);
        }
    }

    else if (strcmp(argv[1], "client") == 0) {

        char *server_ip;

        printf("Server IP: ");
        fflush(stdout);

        char ip_buffer[INET_ADDRSTRLEN];

        if (fgets(
            ip_buffer,
            sizeof(ip_buffer),
            stdin
        ) == NULL) {
            close(sock_fd);
            return EXIT_FAILURE;
        }

        ip_buffer[strcspn(ip_buffer, "\n")] = '\0';

        server_ip = ip_buffer;

        struct sockaddr_in server_addr;

        memset(&server_addr, 0, sizeof(server_addr));

        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(VPN_PORT);

        if (inet_pton(
            AF_INET,
            server_ip,
            &server_addr.sin_addr
        ) != 1) {
            fprintf(stderr, "Invalid server IP\n");
            close(sock_fd);
            return EXIT_FAILURE;
        }

        printf("Connected to %s:%d\n",
               server_ip,
               VPN_PORT);

        while (1) {

            printf("> ");
            fflush(stdout);

            if (fgets(
                buffer,
                sizeof(buffer),
                stdin
            ) == NULL) {
                break;
            }

            buffer[strcspn(buffer, "\n")] = '\0';

            ssize_t n = sendto(
                sock_fd,
                buffer,
                strlen(buffer),
                0,
                (struct sockaddr *)&server_addr,
                sizeof(server_addr)
            );

            if (n < 0) {
                perror("sendto");
                break;
            }

            printf("Sent %zd bytes\n", n);
        }
    }

    else {
        fprintf(
            stderr,
            "Unknown mode: %s\n",
            argv[1]
        );
    }

    close(sock_fd);

    return EXIT_SUCCESS;
}