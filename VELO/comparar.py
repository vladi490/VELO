import argparse
import csv
import math
import secrets
from collections import Counter
from datetime import datetime
from hashlib import sha256
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from velo import cifrar_bytes, descifrar_bytes, guardar_nuevo, nueva_pareja


def medir(datos):
    frecuencias = Counter(datos)
    probabilidades = (n / len(datos) for n in frecuencias.values())
    entropia = sum(-p * math.log2(p) for p in probabilidades)
    bloques = [datos[i:i+16] for i in range(0, len(datos)-15, 16)]
    return round(entropia, 6), len(bloques) - len(set(bloques))


def procesar(metodo, entrada, datos, carpeta):
    if metodo == "Velo":
        k, s = nueva_pareja(256)
        paquete = cifrar_bytes(datos, k, s)
        ruta = carpeta / "cifrados" / (entrada.name + ".velo")
        guardar_nuevo(ruta, paquete)
        guardado = ruta.read_bytes()
        recuperado = descifrar_bytes(guardado, k, s)
        cuerpo = guardado[36:]
    else:
        aes = AESGCM(AESGCM.generate_key(bit_length=256))
        nonce = secrets.token_bytes(12)
        paquete = nonce + aes.encrypt(nonce, datos, None)
        ruta = carpeta / "cifrados" / (entrada.name + ".aes")
        guardar_nuevo(ruta, paquete)
        guardado = ruta.read_bytes()
        recuperado = aes.decrypt(guardado[:12], guardado[12:], None)
        cuerpo = guardado[12:-16]

    if recuperado != datos:
        raise ValueError(f"{entrada.name} / {metodo}: recuperación distinta.")
    destino = carpeta / "recuperados" / entrada.name
    guardar_nuevo(destino, recuperado)
    original = sha256(entrada.read_bytes()).hexdigest()
    final = sha256(destino.read_bytes()).hexdigest()
    if original != final:
        raise ValueError(f"{entrada.name} / {metodo}: SHA-256 distinto.")
    h0, r0 = medir(datos)
    h1, r1 = medir(cuerpo)
    return {
        "archivo": entrada.name, "metodo": metodo, "bytes_original": len(datos),
        "bytes_paquete": len(guardado), "bytes_recuperado": len(recuperado),
        "H_original": h0, "H_cifrado": h1, "repetidos_original": r0,
        "repetidos_cifrado": r1, "sha256_original": original,
        "sha256_recuperado": final, "sha256_paquete": sha256(guardado).hexdigest(),
        "estado": "OK",
    }


def comparar(origen, destino):
    if not origen.is_dir():
        raise ValueError("No se encuentra la carpeta del corpus.")
    if destino.resolve().is_relative_to(origen.resolve()):
        raise ValueError("Usa una salida fuera del corpus.")
    entradas = sorted(p for p in origen.iterdir()
                      if p.is_file() and p.suffix.lower() in {".txt", ".png"})
    if not entradas:
        raise ValueError("Se necesitan archivos TXT o PNG.")
    lote = destino / datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    lote.mkdir(parents=True)
    print("Resultados:", lote)
    print("Archivo        Método       Bytes   Total   H(datos)   Rep.   SHA-256")
    resumen = [
        "Comparación de Velo y AES-256-GCM",
        f"Archivos usados: {', '.join(entrada.name for entrada in entradas)}",
        "",
    ]
    with (lote / "comparacion.csv").open("x", encoding="utf-8-sig", newline="") as f:
        tabla = None
        for entrada in entradas:
            datos = entrada.read_bytes()
            for metodo in ("Velo", "AES-256-GCM"):
                try:
                    fila = procesar(metodo, entrada, datos, lote / metodo)
                except (ValueError, OSError, InvalidTag) as error:
                    mensaje = f"FALLO: {entrada.name} / {metodo} / {type(error).__name__} {error}"
                    (lote / "fallo.txt").write_text(mensaje, encoding="utf-8")
                    raise ValueError(mensaje) from error
                if tabla is None:
                    tabla = csv.DictWriter(f, fieldnames=list(fila), delimiter=";")
                    tabla.writeheader()
                tabla.writerow(fila)
                print(f"{entrada.name:14} {metodo:11} {len(datos):6} "
                      f"{fila['bytes_paquete']:7} {fila['H_cifrado']:10.4f} "
                      f"{fila['repetidos_cifrado']:6}   OK")
                resumen.append(
                    f"{entrada.name} | {metodo} | "
                    f"original: {fila['bytes_original']} bytes | "
                    f"cifrado: {fila['bytes_paquete']} bytes | "
                    f"recuperación: {fila['estado']} | "
                    f"SHA-256 coincide: {fila['sha256_original'] == fila['sha256_recuperado']}"
                )
    n = len(entradas)
    print(f"SHA-256 idéntico | Velo {n}/{n} | AES-256-GCM {n}/{n}")
    resumen.extend(("", f"Archivos comprobados: {n}", f"Velo: {n}/{n} recuperados correctamente",
                    f"AES-256-GCM: {n}/{n} recuperados correctamente"))
    (lote / "comparacion.txt").write_text("\n".join(resumen) + "\n", encoding="utf-8")
    return lote


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description="Compara los resultados de Velo y AES-256-GCM.")
    cli.add_argument("corpus", type=Path, nargs="?", default=Path("corpus_demo"))
    cli.add_argument("salida", type=Path, nargs="?", default=Path("resultados"))
    args = cli.parse_args()
    try:
        comparar(args.corpus, args.salida)
    except (ValueError, OSError) as exc:
        cli.error(str(exc))
