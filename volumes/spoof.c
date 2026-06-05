#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <unistd.h>

/* Cấu trúc gói tin ICMP hoàn chỉnh */
struct icmpheader {
    unsigned char  type;        // Loại ICMP (8: Request, 0: Reply)
    unsigned char  code;        // Mã ICMP (thường là 0)
    unsigned short checksum;    // Mã kiểm tra lỗi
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
    char buffer[1500]; // Bộ đệm chứa toàn bộ gói tin

    memset(buffer, 0, 1500);

    // 1. Tạo cấu trúc tầng IP (IP Header) nằm ở đầu bộ đệm
    struct iphdr *ip = (struct iphdr *) buffer;
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 20;
    ip->saddr = inet_addr("1.1.1.1");     // IP Nguồn giả mạo bừa
    ip->daddr = inet_addr("10.9.0.5");    // IP Đích (Host A)
    ip->protocol = IPPROTO_ICMP;          // Giao thức tầng trên là ICMP
    ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct icmpheader));

    // 2. Tạo cấu trúc tầng ICMP (ICMP Header) nằm ngay sau IP Header
    struct icmpheader *icmp = (struct icmpheader *) (buffer + sizeof(struct iphdr));
    icmp->type = ICMP_ECHO;               // Gửi thông điệp Echo Request (loại 8)
    icmp->code = 0;
    icmp->id = htons(1000);
    icmp->seq = htons(1);
    icmp->checksum = 0;
    // Tính toán Checksum chính xác cho phân đoạn ICMP
    icmp->checksum = in_cksum((unsigned short *)icmp, sizeof(struct icmpheader));

    // 3. Khởi tạo Raw Socket ứng với giao thức định tuyến IPv4
    int sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (sock < 0) {
        perror("Không thể tạo Raw Socket! (Hãy chắc chắn bạn dùng quyền root)");
        return 1;
    }

    // Thiết lập tùy chọn cho phép tự điền IP Header thông qua Socket này
    int one = 1;
    const int *val = &one;
    if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, val, sizeof(one)) < 0) {
        perror("Lỗi thiết lập IP_HDRINCL");
        return 1;
    }

    // 4. Cấu hình địa chỉ đích cho socket hệ thống và tiến hành gửi gói tin
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = ip->daddr;

    printf("Đang gửi gói tin giả mạo từ 1.1.1.1 tới 10.9.0.5...\n");
    if (sendto(sock, buffer, ntohs(ip->tot_len), 0, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        perror("Gửi gói tin thất bại!");
        return 1;
    }

    printf("Gửi gói tin giả mạo thành công!\n");
    close(sock);
    return 0;
}
