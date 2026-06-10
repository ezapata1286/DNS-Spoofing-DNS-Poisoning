#!/usr/bin/env python3
import os
import sys
from scapy.all import sniff, ARP, getmacbyip

# === CONFIGURACIÓN ===
IP_GATEWAY = "202.121.20.1"
INTERFAZ = "eth0"
# =====================

# 1. Obtener la MAC real y legítima del Gateway al arrancar de forma segura
print("[*] Obteniendo la dirección MAC legítima del Gateway...")
MAC_REAL_GATEWAY = getmacbyip(IP_GATEWAY)

if not MAC_REAL_GATEWAY:
    print("[-] No se pudo obtener la MAC del Gateway. Asegúrate de tener conectividad.")
    sys.exit(1)

print(f"[+] MAC Real del Gateway registrada: {MAC_REAL_GATEWAY}")

def detectar_y_mitigar(packet):
    """ Inspecciona los paquetes ARP entrantes para detectar anomalías """
    if packet.haslayer(ARP) and packet[ARP].op == 2: # ARP Reply
        ip_origen = packet[ARP].psrc
        mac_origen = packet[ARP].hwsrc
        
        # Si alguien dice ser el Gateway pero su MAC es distinta a la real...
        if ip_origen == IP_GATEWAY and mac_origen.lower() != MAC_REAL_GATEWAY.lower():
            print(f"\n[⚠️ ALERTA DE SEGURIDAD] ¡Ataque ARP detectado!")
            print(f"    -> El atacante con MAC [{mac_origen}] está suplantando al Gateway.")
            
            # MITIGACIÓN: Forzar la tabla ARP estática del Sistema Operativo con los datos reales
            print("[🛡️ MITIGACIÓN] Forzando entrada ARP estática legítima en el sistema...")
            
            if os.name == 'posix': # Si es Linux
                os.system(f"ip neighbor replace {IP_GATEWAY} lladdr {MAC_REAL_GATEWAY} dev {INTERFAZ} nud permanent")
            elif os.name == 'nt': # Si es Windows
                os.system(f"netsh interface ipv4 add neighbors \"Ethernet\" \"{IP_GATEWAY}\" \"{MAC_REAL_GATEWAY}\"")
                
            print("[+] Mitigación aplicada. Intento de Spoofing neutralizado.")

def main():
    print(f"[*] Defensas activas. Monitoreando tráfico ARP en la interfaz {INTERFAZ}...")
    # Filtrar solo paquetes ARP
    sniff(iface=INTERFAZ, filter="arp", prn=detectar_y_mitigar, store=0)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Cerrando script de monitoreo defensivo.")