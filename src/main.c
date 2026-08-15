#define _DEFAULT_SOURCE
#define _BSD_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <netinet/in.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    struct ether_header *eth_header = (struct ether_header *) packet;
    uint16_t eth_type = ntohs(eth_header->ether_type);
    int offset = sizeof(struct ether_header);

    // Contornar a etiqueta da VLAN (Trunk Link 802.1Q) do GNS3
    if (eth_type == 0x8100) {
        offset += 4; 
    } 
    else if (eth_type != ETHERTYPE_IP) {
        return; // Ignora se não for IPv4 nem VLAN
    }
    
    // O cabeçalho IP começa depois do cabeçalho Ethernet (+ a possível VLAN)
    struct ip *ip_header = (struct ip *)(packet + offset);
    char ip_origem[INET_ADDRSTRLEN];
    char ip_destino[INET_ADDRSTRLEN];
    
    inet_ntop(AF_INET, &(ip_header->ip_src), ip_origem, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), ip_destino, INET_ADDRSTRLEN);
    
    // Deteta Ping (ICMP)
    if (ip_header->ip_p == IPPROTO_ICMP) {
        printf("[INFO] Pacote ICMP (Ping) intercetado! De %s para %s\n", ip_origem, ip_destino);
    }
    // Deteta ligações TCP (SYN)
    else if (ip_header->ip_p == IPPROTO_TCP) {
        int ip_header_len = ip_header->ip_hl * 4;
        struct tcphdr *tcp_header = (struct tcphdr *)(packet + offset + ip_header_len);
        
        uint16_t porto_destino = ntohs(tcp_header->dest);
        
        if (tcp_header->syn && !tcp_header->ack) {
            printf("[ALERTA] Conexao (SYN) para porto %d detetada! IP: %s\n", porto_destino, ip_origem);
            if (porto_destino == 22) {
                printf("  >>> [CRÍTICO] Tentativa de acesso SSH na interface!\n");
            }
        }
    }
}

int main() {
    char errbuf[PCAP_ERRBUF_SIZE];
    
    // Focado APENAS na placa do GNS3
    char *interface = "enp0s8"; 

    printf("=== MINI-IDS ATIVO NA PLACA %s ===\n", interface);

    pcap_t *handle = pcap_open_live(interface, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        printf("Falha ao abrir o dispositivo %s: %s\n", interface, errbuf);
        return 1;
    }

    printf("Sentinela ativa! A suportar Trunks 802.1Q. A aguardar tráfego...\n\n");
    
    pcap_loop(handle, -1, packet_handler, NULL);
    pcap_close(handle);
    return 0;
}