# Simple Layer 3 VPN over UDP

Implementasi sederhana **Layer 3 Virtual Private Network (VPN)** point-to-point yang dibangun from scratch menggunakan bahasa C.

Aplikasi menangkap paket IP melalui Linux **TUN interface**, mengenkripsi paket menggunakan **AES-256-GCM**, kemudian mengirimkannya melalui **UDP** pada jaringan yang tidak dipercaya. Pada endpoint tujuan, paket UDP didekripsi dan diverifikasi sebelum dikembalikan ke TUN interface sebagai traffic IP biasa.

> Project ini dibuat untuk memenuhi tugas seleksi lab sister bagian B tahap 2, "Aku cinta VPN!", yaitu implementasi Layer 3 VPN dengan UDP dan kriptografi, tanpa menggunakan library VPN atau packet crafting yang sudah jadi.

---

## Daftar Isi

* [Fitur](#fitur)
* [Arsitektur](#arsitektur)
* [Environment Pengembangan dan Pengujian](#environment-pengembangan-dan-pengujian)
* [Simulasi Subnet Berbeda](#simulasi-subnet-berbeda)
* [Format Paket VPN](#format-paket-vpn)
* [Kriptografi](#kriptografi)
* [Kebutuhan Sistem](#kebutuhan-sistem)
* [Persiapan](#persiapan)
* [Kompilasi](#kompilasi)
* [Konfigurasi TUN](#konfigurasi-tun)
* [Menjalankan VPN](#menjalankan-vpn)
* [Pengujian](#pengujian)
* [Struktur Project](#struktur-project)
* [Batasan](#batasan)
* [Kesimpulan](#kesimpulan)

---

## Fitur

* Layer 3 VPN menggunakan Linux TUN.
* UDP sebagai protokol transport.
* Enkripsi dan autentikasi menggunakan AES-256-GCM.
* Pre-shared key 256-bit.
* Random nonce untuk setiap packet.
* VPN header dengan:

  * Magic number
  * Version
  * Packet type
  * Sequence number
  * Payload length
* Header VPN digunakan sebagai **Additional Authenticated Data (AAD)**.
* Authentication tag diverifikasi sebelum packet diteruskan ke TUN.
* Point-to-point tunnel antara dua endpoint Linux.
* Mendukung komunikasi melalui jaringan dengan subnet yang berbeda.

---

## Arsitektur

Secara umum, aplikasi bekerja dengan alur:

```text
                Endpoint A
             +-------------+
             | Application |
             +------+------+
                    |
                    v
                 +-----+
                 | tun0|
                 +--+--+
                    |
                    v
             +-------------+
             |    lvpn     |
             | AES-256-GCM |
             +------+------+
                    |
                    | UDP
                    v
          Untrusted / Public Network
                    |
                    | UDP
                    v
             +-------------+
             |    lvpn     |
             | AES-256-GCM |
             +------+------+
                    |
                    v
                 +-----+
                 | tun0|
                 +--+--+
                    |
                    v
             +-------------+
             | Application |
             +-------------+
                Endpoint B
```

### Alur Packet

**Endpoint A:**

```text
IP Packet
   |
   v
TUN
   |
   v
VPN Header + Nonce + AES-GCM Ciphertext + Authentication Tag
   |
   v
UDP
```

**Endpoint B:**

```text
UDP
   |
   v
VPN Packet
   |
   v
Verify Authentication Tag
   |
   v
AES-GCM Decryption
   |
   v
Original IP Packet
   |
   v
TUN
```

Dengan demikian, aplikasi pada endpoint tidak perlu mengetahui bahwa packet tersebut sebelumnya melewati jaringan sebagai encrypted UDP traffic.

---

## Environment Pengembangan dan Pengujian

Project dikembangkan dan diuji menggunakan **VMware** dengan beberapa virtual machine Linux.

| VM            | Sistem Operasi | Fungsi              |
| ------------- | -------------- | ------------------- |
| Fedora A      | Fedora Linux   | VPN Endpoint A      |
| Fedora B      | Fedora Linux   | VPN Endpoint B      |
| Alpine Router | Alpine Linux   | Router antar-subnet |

Fedora digunakan sebagai endpoint VPN karena menyediakan environment Linux lengkap untuk pengembangan dan pengujian aplikasi.

Alpine Linux digunakan sebagai router karena ringan dan cukup untuk melakukan routing antar-subnet tanpa membutuhkan environment desktop yang besar.

---

## Simulasi Subnet Berbeda

Untuk pengujian bonus subnet berbeda, digunakan konfigurasi:

```text
                         Alpine Router
                    +---------------------+
                    |                     |
             eth0   |                     |   eth1
         192.168.10.1                192.168.20.1
                    |                     |
                    +----------+----------+
                               |
                +--------------+--------------+
                |                             |
        192.168.10.0/24                192.168.20.0/24
                |                             |
        +-------+-------+             +-------+-------+
        |    Fedora A   |             |    Fedora B   |
        | 192.168.10.2  |             | 192.168.20.2  |
        +---------------+             +---------------+
```

Sedangkan alamat pada tunnel VPN:

```text
Fedora A tun0 = 10.0.0.1/30
Fedora B tun0 = 10.0.0.2/30
```

Dengan konfigurasi ini, traffic VPN berjalan melalui dua subnet underlay yang berbeda:

```text
Fedora A
192.168.10.2
      |
      v
192.168.10.1
Alpine Router
192.168.20.1
      |
      v
192.168.20.2
Fedora B
```

Sementara traffic yang dilewatkan oleh VPN menggunakan:

```text
10.0.0.1 <======== VPN ========> 10.0.0.2
```

---

## Format Paket VPN

Paket VPN memiliki struktur:

```text
+-----------------------------+
| VPN Header      10 bytes    |
+-----------------------------+
| Nonce           12 bytes    |
+-----------------------------+
| Encrypted Payload           |
|                             |
+-----------------------------+
| Authentication Tag 16 bytes |
+-----------------------------+
```

VPN header terdiri dari:

| Offset |    Size | Field           |
| -----: | ------: | --------------- |
|      0 | 2 bytes | Magic           |
|      2 |  1 byte | Version         |
|      3 |  1 byte | Packet Type     |
|      4 | 4 bytes | Sequence Number |
|      8 | 2 bytes | Payload Length  |

Header tidak dienkripsi, tetapi digunakan sebagai **AAD** pada AES-GCM sehingga perubahan terhadap header juga dapat terdeteksi.

---

## Kriptografi

Project menggunakan **AES-256-GCM** sebagai algoritma kriptografi.

AES-256-GCM dipilih karena merupakan algoritma **Authenticated Encryption with Associated Data (AEAD)** yang menyediakan:

* **Confidentiality** — isi packet IP tidak dapat dibaca oleh pihak yang hanya mengamati jaringan.
* **Integrity** — perubahan terhadap encrypted packet dapat dideteksi.
* **Authentication** — packet hanya diteruskan ke TUN apabila authentication tag valid.
* **AAD support** — VPN header dapat ikut diautentikasi tanpa perlu dienkripsi.

### Key

Key yang digunakan berukuran:

```text
256 bit = 32 bytes
```

Key yang sama digunakan oleh kedua endpoint sebagai **pre-shared key**.

### Nonce

Setiap packet menggunakan nonce baru berukuran 12 bytes yang dihasilkan menggunakan OpenSSL `RAND_bytes()`.

---

## Kebutuhan Sistem

### Software

* Linux
* GCC
* Make
* OpenSSL
* Linux TUN/TAP support

### Sistem yang Digunakan untuk Pengujian

* Fedora Linux
* Alpine Linux
* VMware

### Instalasi Dependensi Fedora

```bash
sudo dnf install gcc make openssl-devel
```

---

## Persiapan

### 1. Clone Repository

```bash
git clone <REPOSITORY_URL>
cd simple-vpn
```

### 2. Membuat Pre-Shared Key

Buat key 32 bytes menggunakan OpenSSL:

```bash
openssl rand 32 > vpn.key
```

Key yang sama harus tersedia pada kedua endpoint.

Contoh mengirim key ke endpoint lain:

```bash
scp vpn.key user@<IP-ENDPOINT-B>:/path/to/simple-vpn/
```

**Jangan commit `vpn.key` ke repository.**

Tambahkan ke `.gitignore`:

```gitignore
vpn.key
*.o
lvpn
```

---

## Kompilasi

Compile menggunakan Makefile:

```bash
make
```

Jika berhasil, executable berikut akan tersedia:

```text
lvpn
```

Untuk membersihkan hasil kompilasi:

```bash
make clean
```

---

## Konfigurasi TUN

Program akan membuat interface `tun0` ketika dijalankan.

Setelah VPN dijalankan, konfigurasi alamat IP pada masing-masing endpoint.

### Fedora A

```bash
sudo ip addr replace 10.0.0.1/30 dev tun0
sudo ip link set tun0 up
```

### Fedora B

```bash
sudo ip addr replace 10.0.0.2/30 dev tun0
sudo ip link set tun0 up
```

Verifikasi:

```bash
ip -br addr
```

Expected:

```text
tun0    UNKNOWN    10.0.0.1/30
```

pada A dan:

```text
tun0    UNKNOWN    10.0.0.2/30
```

pada B.

---

## Menjalankan VPN

VPN menggunakan UDP port `51820`.

### Endpoint A

Jalankan dengan alamat IP underlay Endpoint B:

```bash
sudo ./lvpn <IP-UNDERLAY-B> vpn.key
```

Contoh pada simulasi subnet berbeda:

```bash
sudo ./lvpn 192.168.20.2 vpn.key
```

### Endpoint B

Jalankan dengan alamat IP underlay Endpoint A:

```bash
sudo ./lvpn <IP-UNDERLAY-A> vpn.key
```

Contoh:

```bash
sudo ./lvpn 192.168.10.2 vpn.key
```

Setelah kedua endpoint aktif, `tun0` digunakan sebagai interface VPN.

---

## Pengujian

Pengujian dilakukan untuk memastikan interface VPN, komunikasi IP, dan transfer data dapat berjalan melalui tunnel.

### 1. Pengujian Interface

Pada kedua endpoint:

```bash
ip addr show tun0
```

Pastikan:

```text
Endpoint A: 10.0.0.1/30
Endpoint B: 10.0.0.2/30
```

Periksa routing:

```bash
ip route
```

---

### 2. Pengujian Ping

Dari Endpoint A:

```bash
ping 10.0.0.2
```

Dari Endpoint B:

```bash
ping 10.0.0.1
```

Ping berhasil menunjukkan bahwa packet ICMP dapat melewati VPN tunnel.

---

### 3. Pengujian Transfer File

Buat file berukuran minimal 2 MB:

```bash
dd if=/dev/urandom of=test-5MB.bin bs=1M count=5
```

Kirim file melalui alamat VPN:

```bash
scp test-5MB.bin user@10.0.0.2:/tmp/
```

Verifikasi ukuran file:

```bash
ls -lh /tmp/test-5MB.bin
```

Untuk memastikan file tidak berubah, gunakan checksum.

Pada Endpoint A:

```bash
sha256sum test-5MB.bin
```

Pada Endpoint B:

```bash
sha256sum /tmp/test-5MB.bin
```

Hash harus sama.

---

### 4. Pengamatan Traffic

Traffic VPN dapat diamati dari salah satu endpoint menggunakan:

```bash
sudo tcpdump -ni <interface> udp port 51820
```

Untuk melihat packet dalam hexadecimal:

```bash
sudo tcpdump -ni <interface> -X udp port 51820
```

Pengamatan ini dapat digunakan untuk melihat bahwa traffic yang melewati jaringan underlay merupakan UDP VPN traffic.

---

## Struktur Project

```text
simple-vpn/
├── Makefile
├── README.md
├── .gitignore
└── src/
    ├── lvpn.c
    ├── vpn_packet.h
    ├── vpn_crypto.c
    └── vpn_crypto.h
```

### Penjelasan File

| File           | Fungsi                                                              |
| -------------- | ------------------------------------------------------------------- |
| `lvpn.c`       | Program utama VPN, TUN interface, UDP socket, dan packet forwarding |
| `vpn_packet.h` | Struktur dan encoding/decoding VPN header                           |
| `vpn_crypto.c` | Implementasi AES-256-GCM dan fungsi kriptografi                     |
| `vpn_crypto.h` | Deklarasi fungsi dan konstanta kriptografi                          |
| `Makefile`     | Otomatisasi proses kompilasi                                        |
| `README.md`    | Dokumentasi project                                                 |
| `.gitignore`   | File yang tidak perlu dimasukkan ke repository                      |

---

## Batasan

Project ini merupakan implementasi VPN sederhana untuk keperluan pembelajaran dan simulasi. Beberapa fitur VPN production-grade belum diimplementasikan, seperti:

* Key exchange otomatis.
* Rekeying.
* Manajemen banyak peer.
* NAT traversal.
* Connection/session management.
* Protection terhadap replay packet secara khusus.
* Mekanisme konfigurasi otomatis interface dan routing.

Key digunakan sebagai **pre-shared key** dan harus didistribusikan ke kedua endpoint secara terpisah.

---

## Kesimpulan

Project ini berhasil mengimplementasikan konsep dasar **Layer 3 VPN point-to-point** menggunakan:

* Linux TUN interface
* UDP
* AES-256-GCM
* C
* OpenSSL

Packet IP dari endpoint ditangkap melalui TUN, dienkripsi dan dikirim melalui UDP, kemudian diverifikasi, didekripsi, dan dikembalikan ke TUN pada endpoint tujuan.

Pengujian dilakukan menggunakan dua Fedora VM sebagai endpoint dan Alpine Linux VM sebagai router untuk mensimulasikan komunikasi melalui **subnet yang berbeda**.
