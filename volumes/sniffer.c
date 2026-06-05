#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

/* Hàm callback xử lý gói tin bắt được */
void got_packet(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    // 1. Định vị IP Header (Bỏ qua 14 bytes Ethernet Header)
    struct iphdr *ip = (struct iphdr *)(packet + 14);
    
    struct in_addr src_ip, dst_ip;
    src_ip.s_addr = ip->saddr;
    dst_ip.s_addr = ip->daddr;

    printf("\n-----------------------------------------");
    printf("\n[+] IP Nguồn: %s", inet_ntoa(src_ip));
    printf("\n[+] IP Đích:  %s", inet_ntoa(dst_ip));

    // 2. Nếu là gói tin TCP, tiến hành bóc tách dữ liệu (Dùng cho Task 2.1C)
    if (ip->protocol == IPPROTO_TCP) {
        int ip_header_len = ip->ihl * 4;
        // Định vị TCP Header nằm ngay sau IP Header
        struct tcphdr *tcp = (struct tcphdr *)(packet + 14 + ip_header_len);
        int tcp_header_len = tcp->doff * 4;

        // Định vị vùng dữ liệu (Payload) của ứng dụng (như Telnet)
        u_char *payload = (u_char *)(packet + 14 + ip_header_len + tcp_header_len);
        int payload_len = ntohs(ip->tot_len) - (ip_header_len + tcp_header_len);

        if (payload_len > 0) {
            printf("\n[+] Dữ liệu TCP (Telnet): ");
            for (int i = 0; i < payload_len; i++) {
                // Chỉ in các ký tự đọc được hoặc xuống dòng
                if (payload[i] >= 32 && payload[i] <= 126) {
                    printf("%c", payload[i]);
                } else if (payload[i] == '\r' || payload[i] == '\n') {
                    printf("\n");
                }
            }
        }
    }
    printf("\n-----------------------------------------");
}

int main() {
    pcap_t *handle;
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    
    // ----------------------------------------------------
    // CẤU HÌNH TẠI ĐÂY CHO CÁC TASK B VÀ C:
    // Mặc định ban đầu để "icmp" để làm Task 2.1A
    char filter_exp[] = "tcp port 23"; 
    // ----------------------------------------------------

    bpf_u_int32 net = 0;

    // THAY THẾ: "br-c93733e9f913" bằng interface mạng Docker của bạn (lệnh ifconfig)
    // Tham số thứ 3 là '1' nghĩa là BẬT chế độ Promiscuous Mode
    char *dev = "br-684777857ad7"; 
    
    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Lỗi mở card mạng %s: %s\n", dev, errbuf);
        return 1;
    }

    if (pcap_compile(handle, &fp, filter_exp, 0, net) < 0 || pcap_setfilter(handle, &fp) < 0) {
        fprintf(stderr, "Lỗi cấu hình bộ lọc BPF\n");
        return 1;
    }

    printf("Trình Sniffer hoạt động trên %s. Đang chờ gói tin...\n", dev);
    pcap_loop(handle, -1, got_packet, NULL);

    pcap_close(handle);
    return 0;
}
