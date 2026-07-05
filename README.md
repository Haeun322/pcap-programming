# PCAP Programming Assignment

화이트햇스쿨 네트워크 보안 과제용 PCAP 패킷 정보 출력 프로그램입니다.

## 기능

- Ethernet Header: source MAC, destination MAC 출력
- IPv4 Header: source IP, destination IP, IP header length, total length 출력
- TCP Header: source port, destination port, TCP header length, flags 출력
- TCP payload가 HTTP 메시지로 보이면 application data 출력
- UDP 등 TCP가 아닌 패킷은 BPF 필터와 코드 조건으로 제외
- live capture(`-i`)와 offline pcap 분석(`-r`) 모두 지원

## 빌드

```bash
sudo apt update
sudo apt install -y build-essential libpcap-dev
make
```

## 실행

```bash
sudo ./pcap_http_sniffer -i enp0s3
```

패킷 수를 제한하려면 `-c`를 사용합니다.

```bash
sudo ./pcap_http_sniffer -i enp0s3 -c 10
```

저장된 pcap 파일을 분석하려면 다음처럼 실행합니다.

```bash
./pcap_http_sniffer -r http_sample.pcap -c 5
```

HTTP 평문 트래픽은 예를 들어 별도 터미널에서 아래 명령으로 만들 수 있습니다.

```bash
curl http://example.com/
```

HTTPS는 payload가 암호화되어 HTTP 메시지 본문이 평문으로 보이지 않습니다.
