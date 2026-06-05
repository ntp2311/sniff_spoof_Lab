#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <unistd.h>

/* Cấu trúc ICMP Header chuẩn */
struct icmpheader {
    unsigned char  type;        // 8: ICMP Echo Request, 0: Echo Reply
    unsigned char  code;        // Thường là 0
    unsigned short checksum;    // Mã kiểm tra lỗi cho phân đoạn ICMP
    unsigned short id;          // Định danh gói tin
    unsigned short seq;         // Số thứ tự gói tin
};

/* Hàm tính Checksum bắt buộc cho ICMP Header */
unsigned short in_cksum(unsigned short *addr, int len) {
    int nleft = len;
    int sum = 0;
    unsigned short *w = addr;
    unsigned short answer = 0;

    while (nleft > 1) {
        sum += *w++;
        nleft -= 2;
    }
    if (nleft == 1) {
        *(unsigned char *)(&answer) = *(unsigned char *)w;
        sum += answer;
    }
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    answer = ~sum;
    return answer;
}

int main() {
    struct sockaddr_in sin;
    char buffer[1500]; // Bộ đệm chứa toàn bộ gói tin thô

    memset(buffer, 0, 1500);

    // ==========================================
    // CẤU HÌNH CÁC THÔNG SỐ GIẢ MẠO TẠI ĐÂY
    // ==========================================
    char *ip_nguon_gia_mao = "10.9.0.99";   // IP giả mạo của một máy khác (Task 2.2B)
    char *ip_dich_remote   = "8.8.8.8";     // Máy đích thực tế ngoài Internet (Google DNS)
    // ==========================================

    // BƯỚC 1: Xây dựng IP Header (Nằm ở đầu bộ đệm)
    struct iphdr *ip = (struct iphdr *) buffer;
    ip->version  = 4;                       // IPv4
    ip->ihl      = 5;                       // Kích thước Header = 5 * 4 = 20 bytes
    ip->tos      = 0;
    ip->id       = htons(54321);
    ip->frag_off = 0;
    ip->ttl      = 64;                      // Time-To-Live
    ip->protocol = IPPROTO_ICMP;            // Giao thức tầng trên là ICMP
    ip->saddr    = inet_addr(ip_nguon_gia_mao); 
    ip->daddr    = inet_addr(ip_dich_remote);
    
    // Tổng chiều dài gói tin = IP Header (20 bytes) + ICMP Header (8 bytes)
    ip->tot_len  = htons(sizeof(struct iphdr) + sizeof(struct icmpheader));
    
    // Để checksum bằng 0, hệ điều hành (Kernel) sẽ tự động tính toán hộ cho IP Header
    ip->check    = 0; 

    // BƯỚC 2: Xây dựng ICMP Header (Nằm ngay sau IP Header)
    struct icmpheader *icmp = (struct icmpheader *) (buffer + sizeof(struct iphdr));
    icmp->type     = ICMP_ECHO;             // Loại 8 (Echo Request)
    icmp->code     = 0;
    icmp->id       = htons(1234);
    icmp->seq      = htons(1);
    icmp->checksum = 0;
    // BẮT BUỘC: Tự tính Checksum cho ICMP Header nếu không gói tin sẽ bị máy đích drop
    icmp->checksum = in_cksum((unsigned short *)icmp, sizeof(struct icmpheader));

    // BƯỚC 3: Khởi tạo Raw Socket
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sock < 0) {
        perror("[-] Thất bại! Không thể tạo Raw Socket (Cần chạy với sudo)");
        return 1;
    }

    // BƯỚC 4: Bật tùy chọn IP_HDRINCL để báo hiệu ta tự cung cấp IP Header
    int one = 1;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("[-] Lỗi cấu hình định tuyến IP_HDRINCL");
        return 1;
    }

    // Cấu hình socket hệ thống và bắn gói tin đi
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ip->daddr;

    printf("[+] Đang tiến hành tiêm gói ICMP giả mạo: [%s] -> [%s]...\n", ip_nguon_gia_mao, ip_dich_remote);
    if (sendto(sock, buffer, ntohs(ip->tot_len), 0, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        perror("[-] Gửi gói tin thất bại!");
        return 1;
    }

    printf("[+] Gửi thành công! Hãy kiểm tra Wireshark.\n");
    close(sock);
    return 0;
}
