CC := gcc
CFLAGS := -D_DEFAULT_SOURCE -Wall -Wextra -std=c11 -O2
LDLIBS := -lpcap
TARGET := pcap_http_sniffer

.PHONY: all clean

all: $(TARGET)

$(TARGET): pcap_http_sniffer.c myheader.h
	$(CC) $(CFLAGS) -o $@ pcap_http_sniffer.c $(LDLIBS)

clean:
	rm -f $(TARGET)
