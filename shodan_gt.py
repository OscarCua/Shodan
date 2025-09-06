import shodan
from collections import defaultdict

# DATOS DEL ESTUDIANTE
CARNET = "1990-20-4402"
NOMBRE = "Oscar Evanilson Cuá Noj"
CURSO = "SEGURIDAD Y AUDITORÍA DE SISTEMAS"
SECCION = "B"

# API SHODAN
API_KEY = "3ZTPyLePJOLqVf7IWvImsAVpIW1raP0Z"  
api = shodan.Shodan(API_KEY)

def main():
    # La API gratuita de shodan esta limitada en hacer busquedas generales por eso se agrego una lista de IPs
    ips = [
        "181.174.76.2",   
        "192.168.0.1"
    ]

    total_ips = set()
    puertos_dict = defaultdict(set)

    print("-"*60)
    print("CONSULTA DE IPs CON SHODAN")
    print("-"*60)

    for ip in ips:
        try:
            host = api.host(ip)

            total_ips.add(ip)

            print(f"\n[+] Información de {ip}")
            print("-"*40)
            print(f"Organización: {host.get('org', 'N/A')}")
            print(f"ISP: {host.get('isp', 'N/A')}")
            print(f"País: {host.get('country_name', 'N/A')}")

            # Revisar los servicios/puertos detectados
            for item in host['data']:
                port = item['port']
                product = item.get('product', 'N/A')
                data = item.get('data', '').strip()

                puertos_dict[port].add(ip)

                print(f"  - Puerto: {port}")
                print(f"    Servicio: {product}")
                print(f"    Datos: {data[:100]}...\n")

        except shodan.APIError as e:
            print(f"[X] Error con {ip}: {e}")


    # RESUMEN FINAL
    print("\n" + "-"*60)
    print("RESUMEN")
    print("-"*60)
    print(f"Total de direcciones IP consultadas: {len(total_ips)}")
    print("Total de IPs por puerto abierto:")
    for port, ips_set in puertos_dict.items():
        print(f"  - Puerto {port}: {len(ips_set)} IPs")

    print("\n" + "-"*60)
    print("DATOS DEL ESTUDIANTE")
    print("-"*60)
    print(f"Carnet: {CARNET}")
    print(f"Nombre: {NOMBRE}")
    print(f"Curso: {CURSO}")
    print(f"Sección: {SECCION}")

if __name__ == "__main__":
    main()
