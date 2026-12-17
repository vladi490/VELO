
from collections import Counter
from hashlib import sha256

from velo import cifrar_texto, descifrar_texto, integral


def parametros(ficticia: str) -> tuple[int, int]:
    resumen = sha256(ficticia.encode("utf-8")).digest()
    k = 1 + int.from_bytes(resumen[:2], "big") % 107
    s = k + 1 + int.from_bytes(resumen[2:4], "big") % (108 - k)
    return k, s


def ensayo():
    mensaje = "Velo ç Ç"
    pares = set()
    saltos = Counter()
    paquetes = Counter()
    for i in range(1000):
        k, s = parametros(f"VELO-{i:04d}")
        pares.add((k, s))
        salto = integral(k, s) % 108
        saltos[salto] += 1
        paquete = cifrar_texto(mensaje, k, s)
        paquetes[paquete] += 1
        if descifrar_texto(paquete, k, s) != mensaje:
            raise ValueError(f"Fallo de recuperación en la fila {i + 1}.")
    return {
        "Entradas ficticias": sum(saltos.values()),
        "Parejas distintas": len(pares),
        "Desplazamientos distintos": len(saltos),
        "Cifrados distintos": len(paquetes),
        "Repeticiones tras la primera aparición": 1000 - len(paquetes),
        "Mayor grupo con el mismo cifrado": max(paquetes.values()),
        "Casos con desplazamiento cero": saltos[0],
        "Recuperaciones verificadas": sum(paquetes.values()),
    }


if __name__ == "__main__":
    print("Velo v2 | Ensayo de equivalencias | Módulo 108")
    for nombre, cantidad in ensayo().items():
        print(f"{nombre:<42} {cantidad:4d}")
