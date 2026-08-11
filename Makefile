CC = gcc

CFLAGS = -Wall -Wextra -O2

LDFLAGS = -lcrypto

TARGET = lvpn

SRC = \
	src/lvpn.c \
	src/vpn_crypto.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f $(TARGET)

.PHONY: all clean