import argparse
import secrets
import sys
from hashlib import sha256
from pathlib import Path
from string import ascii_uppercase

MINUSCULAS = "abcdefghijklmnñopqrstuvwxyzáéíóúü"
SIGNOS = " 0123456789.,ç;:¿?¡!-_'\"()@#$%&*/\\+=<>[]{}"
ALFABETO = MINUSCULAS + MINUSCULAS.upper() + SIGNOS
CODIGOS = {letra: i for i, letra in enumerate(ALFABETO, 1)}
CODIGOS["Ç"] = CODIGOS["ç"]
MAX_CODIGO = len(ALFABETO)


def integral(k: int, s: int) -> int:
    if k >= s:
        raise ValueError("K debe ser menor que S.")
    return (s**3 - k**3 + 2) // 3


def nueva_pareja(modulo: int) -> tuple[int, int]:
    if modulo < 2:
        raise ValueError("El tamaño del grupo debe ser mayor que uno.")
    while True:
        k = secrets.randbelow(MAX_CODIGO - 1) + 1
        s = k + secrets.randbelow(MAX_CODIGO - k) + 1
        if integral(k, s) % modulo:
            return k, s


def validar_clave(k: int, s: int) -> None:
    if not 1 <= k < s <= MAX_CODIGO:
        raise ValueError(
            f"Elige dos números del diccionario entre 1 y {MAX_CODIGO}, "
            "y asegúrate de que K sea menor que S."
        )


def letras(texto: str, k: int, s: int, inverso: bool = False) -> str:
    validar_clave(k, s)
    if any(c not in ascii_uppercase for c in texto):
        raise ValueError("Esta opción solo admite letras de la A a la Z.")
    salto = integral(k, s) * (-1 if inverso else 1)
    return "".join(ascii_uppercase[(ord(c) - 65 + salto) % 26] for c in texto)


def demo() -> None:
    k, s = nueva_pareja(26)
    salto = integral(k, s)

    print(f"Ejemplo con los números K={k} y S={s}")
    print(f"Integral de x^2 = ({s}^3 - {k}^3)/3 = {s**3-k**3}/3")
    print(f"Redondeo hacia arriba = {salto}  |  modulo 26")
    original = "HOLA"
    cifrado = letras(original, k, s)
    for a, b in zip(original, cifrado):
        m, c = ord(a)-65, ord(b)-65
        print(f"{a}   ({m:2} + {salto}) % 26 = {c:2}   {b}   ({c:2} - {salto}) % 26 = {m:2}   {a}")
    print(f"{original} -> {cifrado} -> {letras(cifrado, k, s, True)}")


def cifrar_texto(texto: str, k: int, s: int) -> str:
    validar_clave(k, s)
    salto = integral(k, s)
    codigos = []
    for pos, letra in enumerate(texto, 1):
        if letra not in CODIGOS:
            raise ValueError(
                f"El símbolo en la posición {pos} no cabe en un mensaje. "
                "Prueba a guardarlo como archivo."
            )
        numero = (CODIGOS[letra] - 1 + salto) % 108 + 1
        marca = "C" if letra == "Ç" else ""
        codigos.append(f"{numero:03}{marca}")
    return "-".join(codigos) + "." + sha256(texto.encode()).hexdigest()


def descifrar_texto(paquete: str, k: int, s: int) -> str:
    validar_clave(k, s)
    salto = integral(k, s)
    partes = paquete.strip().split(".")
    if len(partes) == 3 and partes[0] == "V2":
        _, cuerpo, huella = partes
    elif len(partes) == 2:
        cuerpo, huella = partes
    elif len(partes) == 3:
        raise ValueError("Este texto no pertenece a una versión compatible de Velo.")
    else:
        raise ValueError("El texto cifrado está incompleto o tiene un formato incorrecto.")
    letras_claras = []
    for parte in cuerpo.split("-") if cuerpo else []:
        try:
            numero = int(parte[:3])
        except ValueError as error:
            raise ValueError("El texto cifrado contiene un símbolo no válido.") from error
        if not 1 <= numero <= 108 or parte[:3] != f"{numero:03}":
            raise ValueError("El texto cifrado contiene un símbolo no válido.")
        letra = ALFABETO[(numero - 1 - salto) % 108]
        if parte[3:]:
            if parte[3:] != "C" or letra != "ç":
                raise ValueError("El texto cifrado no coincide con estos números.")
            letra = "Ç"
        letras_claras.append(letra)
    original = "".join(letras_claras)
    if sha256(original.encode()).hexdigest() != huella:
        raise ValueError("El texto no coincide con estos números o está dañado.")
    return original


def desplazar(datos: bytes, salto: int) -> bytes:
    tabla = bytes((n + salto) % 256 for n in range(256))
    return datos.translate(tabla)


def cifrar_bytes(datos: bytes, k: int, s: int) -> bytes:
    validar_clave(k, s)
    return b"VLO2" + sha256(datos).digest() + desplazar(datos, integral(k, s))


def descifrar_bytes(paquete: bytes, k: int, s: int) -> bytes:
    validar_clave(k, s)
    if len(paquete) < 36 or paquete[:4] != b"VLO2":
        raise ValueError("El archivo no tiene un formato Velo válido.")
    datos = desplazar(paquete[36:], -integral(k, s))
    if sha256(datos).digest() != paquete[4:36]:
        raise ValueError("El archivo no coincide con estos números o está dañado.")
    return datos


def guardar_nuevo(ruta: Path, datos: bytes) -> None:
    if ruta.exists() and ruta.is_dir():
        raise ValueError("El destino debe incluir el nombre del archivo, no solo una carpeta.")
    try:
        ruta.parent.mkdir(parents=True, exist_ok=True)
        with ruta.open("xb") as salida:
            salida.write(datos)
    except PermissionError as error:
        raise PermissionError(
            f"No tienes permiso para guardar en «{ruta.parent}». "
            "Elige otra carpeta donde puedas guardar archivos."
        ) from error


def preparar_ruta(origen: Path, carpeta: Path, cifrar: bool) -> Path:
    if cifrar:
        nombre = f"{origen.name}.velo"
    elif origen.name.lower().endswith(".velo"):
        nombre = origen.name[:-len(".velo")]
    else:
        nombre = f"{origen.stem}_abierto{origen.suffix}"
    return carpeta / nombre


def pedir_clave() -> tuple[int, int]:
    k = int(input(f"Número para K (1-{MAX_CODIGO}): "))
    s = int(input(f"Número para S (1-{MAX_CODIGO}): "))
    validar_clave(k, s)
    return k, s


def mostrar_titulo(titulo: str) -> None:
    print("\n" + "=" * 48)
    print(f"  {titulo}")
    print("=" * 48)


def procesar(
    accion: str,
    mensaje: str | None = None,
    origen: Path | None = None,
    destino: Path | None = None,
    k: int | None = None,
    s: int | None = None,
    mostrar_resultado: bool = False,
) -> None:
    es_texto = accion.endswith("texto")
    cifrar = accion.startswith("cifrar")
    if k is None and s is None:
        if cifrar:
            k, s = nueva_pareja(MAX_CODIGO if es_texto else 256)
        else:
            k, s = pedir_clave()
    elif k is None or s is None:
        raise ValueError("Indica los dos números de la clave: K y S.")
    validar_clave(k, s)

    if es_texto:
        if mensaje is None:
            raise ValueError("Escribe el mensaje que quieres usar.")
        transformar = cifrar_texto if cifrar else descifrar_texto
        resultado = transformar(mensaje, k, s)
        if mostrar_resultado:
            print("\n" + "-" * 48)
            print("  Aquí tienes el resultado:")
            print("-" * 48)
        print(resultado)
        if mostrar_resultado:
            print("-" * 48)
    else:
        if origen is None or destino is None:
            raise ValueError("Indica el archivo que quieres usar y dónde guardar el resultado.")
        operar = cifrar_bytes if cifrar else descifrar_bytes
        resultado = operar(origen.read_bytes(), k, s)
        guardar_nuevo(destino, resultado)
        print(f"\n[OK] Guardé el archivo en:\n     {destino}")
        if not cifrar:
            print("[OK] El archivo se abrió y comprobó correctamente.")
    if cifrar:
        if mostrar_resultado:
            print()
        print(f"Guarda estos números para abrirlo después: K={k} S={s}")


def menu() -> None:
    opciones = {
        "1": "cifrar-texto",
        "2": "descifrar-texto",
        "3": "cifrar-archivo",
        "4": "descifrar-archivo",
        "5": "diccionario",
        "6": "demo",
    }
    titulos = {
        "cifrar-texto": "Guardar un mensaje",
        "descifrar-texto": "Abrir un mensaje",
        "cifrar-archivo": "Guardar un archivo",
        "descifrar-archivo": "Abrir un archivo",
        "diccionario": "Números de letras y símbolos",
        "demo": "Un ejemplo paso a paso",
    }
    while True:
        print("\n+" + "-" * 46 + "+")
        print("|" + " VELO: mensajes y archivos".ljust(46) + "|")
        print("+" + "-" * 46 + "+")
        print("|  MENSAJES".ljust(47) + "|")
        print("|  [1] Guardar un mensaje".ljust(47) + "|")
        print("|  [2] Abrir un mensaje".ljust(47) + "|")
        print("|".ljust(47) + "|")
        print("|  ARCHIVOS".ljust(47) + "|")
        print("|  [3] Guardar un archivo".ljust(47) + "|")
        print("|  [4] Abrir un archivo".ljust(47) + "|")
        print("|".ljust(47) + "|")
        print("|  [5] Ver letras y símbolos".ljust(47) + "|")
        print("|  [6] Ver un ejemplo".ljust(47) + "|")
        print("|  [0] Salir".ljust(47) + "|")
        print("+" + "-" * 46 + "+")
        try:
            opcion = input("  ¿Qué quieres hacer? ").strip()
        except EOFError:
            print("\nHasta luego.")
            return
        if opcion == "0":
            print("Hasta luego.")
            return
        accion = opciones.get(opcion)
        if accion is None:
            print("\nNo encuentro esa opción. Elige un número del menú.")
            continue
        try:
            mostrar_titulo(titulos[accion])
            if accion == "diccionario":
                for numero, letra in enumerate(ALFABETO, 1):
                    nombre = {" ": "(espacio)", "ç": "ç / Ç"}.get(letra, letra)
                    print(f"{numero:3}  {nombre}")
            elif accion == "demo":
                demo()
            elif accion.endswith("texto"):
                mensaje = input(
                    "Escribe el mensaje: " if accion == "cifrar-texto"
                    else "Pega aquí el mensaje guardado: "
                )
                procesar(accion, mensaje=mensaje, mostrar_resultado=True)
            else:
                origen = Path(input("Ruta del archivo que quieres usar: ").strip().strip('"')).expanduser()
                carpeta = input(
                    "Carpeta donde guardar el resultado (se creará si hace falta): "
                ).strip().strip('"')
                if not carpeta:
                    raise ValueError("Indica una carpeta para guardar el resultado.")
                destino = preparar_ruta(
                    origen, Path(carpeta).expanduser(), accion == "cifrar-archivo"
                )
                print(f"\nEl resultado se guardará aquí:\n{destino}\n")
                procesar(accion, origen=origen, destino=destino)
        except FileExistsError:
            print("\nEse archivo ya existe. Elige otra carpeta o cambia el nombre.")
        except (ValueError, OSError, EOFError) as error:
            print(f"\nNo se pudo completar: {error}")


def crear_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Guarda y abre mensajes o archivos con Velo.")
    acciones = parser.add_subparsers(dest="accion")
    acciones.add_parser("demo", help="Ver un ejemplo")
    acciones.add_parser("diccionario", help="Ver los números de las letras y símbolos")
    for verbo in ("cifrar", "descifrar"):
        for tipo in ("texto", "archivo"):
            cmd = acciones.add_parser(f"{verbo}-{tipo}")
            if tipo == "texto":
                cmd.add_argument("mensaje", nargs="?", help="Mensaje que quieres guardar")
            else:
                cmd.add_argument("origen", type=Path, help="Archivo que quieres usar")
                cmd.add_argument("destino", type=Path, help="Dónde guardar el resultado")
            cmd.add_argument("--k", type=int, help="Primer número de la clave")
            cmd.add_argument("--s", type=int, help="Segundo número de la clave")
    return parser


def main(argv: list[str] | None = None) -> None:
    argumentos = sys.argv[1:] if argv is None else argv
    if not argumentos:
        return menu()
    parser = crear_parser()
    args = parser.parse_args(argumentos)
    if args.accion == "demo":
        return demo()
    if args.accion == "diccionario":
        for i, c in enumerate(ALFABETO, 1):
            print(f"{i:3}  " + {" ": "(espacio)", "ç": "ç / Ç"}.get(c, c))
        return
    if (args.k is None) != (args.s is None):
        parser.error("Indica los dos números de la clave: --k y --s.")
    try:
        mensaje = None
        if args.accion.endswith("texto"):
            mensaje = args.mensaje
            if mensaje is None:
                mensaje = input("Escribe el mensaje: ")
        procesar(
            args.accion, mensaje=mensaje, origen=getattr(args, "origen", None),
            destino=getattr(args, "destino", None), k=args.k, s=args.s,
        )
    except FileExistsError:
        parser.error("Ese archivo ya existe. Elige otro nombre para no reemplazarlo.")
    except (ValueError, OSError, EOFError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
