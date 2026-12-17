import csv
import io
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import comparar
import velo
from prueba_contrasenas import ensayo

RAIZ = Path(__file__).resolve().parents[1]


def cli(*args, entrada=""):
    return subprocess.run(
        [sys.executable, str(RAIZ / "velo.py"), *args],
        input=entrada, capture_output=True, encoding="utf-8",
        env={**os.environ, "PYTHONUTF8": "1"}, timeout=15,
    )


class PruebasVelo(unittest.TestCase):
    def test_integral_exacta(self):
        self.assertEqual(velo.integral(2, 3), 7)
        self.assertEqual(velo.integral(0, 3), 9)
        self.assertEqual(velo.integral(0, 2), 3)
        n = 10**20
        self.assertEqual(velo.integral(n, n+1), n*n+n+1)
        for k, s in [(2, 2), (5, 1)]:
            with self.assertRaises(ValueError):
                velo.integral(k, s)

    def test_referencia(self):
        self.assertEqual(velo.letras("HOLA", 2, 3), "OVSH")
        self.assertEqual(velo.letras("OVSH", 2, 3, True), "HOLA")
        self.assertEqual(velo.letras("AZZA", 2, 3), "HGGH")
        self.assertEqual(velo.letras("D", 2, 3, True), "W")

    def test_diccionario(self):
        self.assertEqual(len(velo.ALFABETO), 108)
        self.assertEqual(set(velo.CODIGOS.values()), set(range(1, 109)))
        for letra, n in zip("añüAÑPZÜ 09çÇ\\}", [1,15,33,34,48,50,60,66,67,68,77,80,80,100,108]):
            self.assertEqual(velo.CODIGOS[letra], n)

    def test_textos_y_variantes(self):
        for t in ("", "Hola mundo", "çÇÇç", velo.ALFABETO + "Ç"):
            paquete = velo.cifrar_texto(t, 2, 3)
            self.assertFalse(paquete.startswith("V2."))
            self.assertEqual(velo.descifrar_texto(paquete, 2, 3), t)
        self.assertTrue(velo.cifrar_texto("a}", 2, 3).startswith("008-007."))

    def test_descifra_mensajes_con_etiqueta_anterior(self):
        anterior = velo.cifrar_texto("Hola, mundo", 2, 3)
        cuerpo, huella = anterior.split(".")
        self.assertEqual(
            velo.descifrar_texto(f"V2.{cuerpo}.{huella}", 2, 3),
            "Hola, mundo",
        )

    def test_texto_invalido(self):
        with self.assertRaises(ValueError):
            velo.cifrar_texto("🚲", 2, 3)
        paquete = velo.cifrar_texto("Hola", 2, 3)
        for dato in (paquete, "V2.000.x", "V2.109.x", "V2.001X.x", "truncado"):
            with self.assertRaises(ValueError):
                velo.descifrar_texto(dato, 3, 4)

    def test_pareja_aleatoria_sin_salto_nulo(self):
        for modulo in (0, 1):
            with self.assertRaises(ValueError):
                velo.nueva_pareja(modulo)
        with patch("velo.secrets.randbelow", side_effect=[0, 0, 1, 0]):
            self.assertEqual(velo.nueva_pareja(3), (2, 3))
        for modulo in (108, 256):
            k, s = velo.nueva_pareja(modulo)
            self.assertGreaterEqual(k, 1)
            self.assertLessEqual(s, 108)
            self.assertLess(k, s)
            self.assertNotEqual(velo.integral(k, s) % modulo, 0)

    def test_clave_fuera_del_diccionario(self):
        for k, s in ((0, 2), (2, 109), (3, 2)):
            with self.assertRaises(ValueError):
                velo.validar_clave(k, s)
        with self.assertRaises(ValueError):
            velo.cifrar_texto("Hola", 0, 3)

    def test_bytes_extremos_y_vacio(self):
        for datos in (b"", b"\x00\xff", bytes(range(256))):
            paquete = velo.cifrar_bytes(datos, 2, 3)
            self.assertEqual(len(paquete), len(datos) + 36)
            self.assertEqual(velo.descifrar_bytes(paquete, 2, 3), datos)
        self.assertEqual(velo.desplazar(b"\x00\xff", 7), b"\x07\x06")

    def test_bytes_modificados(self):
        paquete = velo.cifrar_bytes(b"ABC", 2, 3)
        for dato in (b"", paquete[:-1], paquete[:-1] + b"X", b"!" + paquete[1:]):
            with self.assertRaises(ValueError):
                velo.descifrar_bytes(dato, 2, 3)
        with self.assertRaises(ValueError):
            velo.descifrar_bytes(paquete, 1, 2)

    def test_cli_mensaje_interactivo(self):
        r = cli("cifrar-texto", "¡Hola, Ç!")
        self.assertEqual(r.returncode, 0, r.stderr)
        paquete, parametros = r.stdout.splitlines()
        k, s = [dato.split("=")[1] for dato in parametros.split()[-2:]]
        d = cli("descifrar-texto", entrada=f"{paquete}\n{k}\n{s}\n")
        self.assertEqual(d.returncode, 0, d.stderr)
        self.assertIn("¡Hola, Ç!", d.stdout)

    def test_menu_de_inicio(self):
        r = cli(entrada="0\n")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("VELO: mensajes y archivos", r.stdout)
        self.assertIn("[1] Guardar un mensaje", r.stdout)
        self.assertIn("¿Qué quieres hacer?", r.stdout)
        self.assertIn("Hasta luego.", r.stdout)

    def test_menu_guarda_y_abre_un_mensaje(self):
        guardado = cli(entrada="1\nHola\n0\n")
        self.assertEqual(guardado.returncode, 0, guardado.stderr)
        lineas = guardado.stdout.splitlines()
        paquete = next(
            linea for linea in lineas
            if linea.count(".") == 1 and len(linea.rsplit(".", 1)[-1]) == 64
        )
        clave = next(linea for linea in lineas if "Guarda estos números" in linea)
        k = clave.split("K=")[1].split()[0]
        s = clave.split("S=")[1]
        abierto = cli(entrada=f"2\n{paquete}\n{k}\n{s}\n0\n")
        self.assertEqual(abierto.returncode, 0, abierto.stderr)
        self.assertIn("Aquí tienes el resultado:", abierto.stdout)
        self.assertIn("Hola", abierto.stdout)

    def test_cli_no_sobrescribe_ni_guarda_fallos(self):
        with tempfile.TemporaryDirectory() as carpeta:
            p = Path(carpeta)
            origen, cifrado, destino = p/"a", p/"b", p/"c"
            origen.write_bytes(b"ABC")
            ks = ("--k", "2", "--s", "3")
            self.assertEqual(cli("cifrar-archivo", origen, cifrado, *ks).returncode, 0)
            self.assertNotEqual(cli("descifrar-archivo", cifrado, destino, "--k", "1", "--s", "2").returncode, 0)
            self.assertFalse(destino.exists())
            self.assertNotEqual(cli("cifrar-archivo", origen, origen, *ks).returncode, 0)
            self.assertEqual(origen.read_bytes(), b"ABC")
            self.assertEqual(cli("descifrar-archivo", cifrado, destino, *ks).returncode, 0)
            self.assertEqual(destino.read_bytes(), b"ABC")

    def test_menu_guarda_archivo_en_carpeta_elegida(self):
        with tempfile.TemporaryDirectory() as carpeta:
            base = Path(carpeta)
            origen = base / "mensaje.txt"
            carpeta_cifrados = base / "cifrados"
            carpeta_abiertos = base / "abiertos"
            origen.write_bytes(b"Hola, archivo.")

            cifrado = cli(entrada=f'3\n"{origen}"\n"{carpeta_cifrados}"\n0\n')
            self.assertEqual(cifrado.returncode, 0, cifrado.stderr)
            paquete = carpeta_cifrados / "mensaje.txt.velo"
            self.assertTrue(paquete.is_file())
            clave = next(
                linea for linea in cifrado.stdout.splitlines()
                if linea.startswith("Guarda estos números")
            )
            k = clave.split("K=")[1].split()[0]
            s = clave.split("S=")[1]

            abierto = cli(
                entrada=f'4\n"{paquete}"\n"{carpeta_abiertos}"\n{k}\n{s}\n0\n'
            )
            self.assertEqual(abierto.returncode, 0, abierto.stderr)
            self.assertEqual((carpeta_abiertos / "mensaje.txt").read_bytes(), origen.read_bytes())

    def test_metricas(self):
        self.assertEqual(comparar.medir(b""), (0, 0))
        self.assertEqual(comparar.medir(bytes(range(256))), (8, 0))
        self.assertEqual(comparar.medir(b"a"*48), (0, 2))

    def test_comparacion_seis_archivos(self):
        with tempfile.TemporaryDirectory() as carpeta, redirect_stdout(io.StringIO()):
            raiz_temporal = Path(carpeta)
            corpus = raiz_temporal / "corpus_demo"
            corpus.mkdir()
            muestras = {
                "texto_1.txt": b"Prueba de comparacion uno.",
                "texto_2.txt": b"Prueba de comparacion dos.",
                "texto_3.txt": b"Prueba de comparacion tres.",
                "imagen_1.png": b"imagen de prueba uno",
                "imagen_2.png": b"imagen de prueba dos",
                "imagen_3.png": b"imagen de prueba tres",
            }
            for nombre, datos in muestras.items():
                (corpus / nombre).write_bytes(datos)
            lote = comparar.comparar(corpus, raiz_temporal / "resultados")
            with (lote/"comparacion.csv").open(encoding="utf-8-sig") as f:
                filas = list(csv.DictReader(f, delimiter=";"))
            self.assertEqual(len(filas), 12)
            resumen = (lote / "comparacion.txt").read_text(encoding="utf-8")
            self.assertIn("Velo: 6/6 recuperados correctamente", resumen)
            self.assertIn("AES-256-GCM: 6/6 recuperados correctamente", resumen)
            for fila in filas:
                datos = (corpus / fila["archivo"]).read_bytes()
                copia = lote / fila["metodo"] / "recuperados" / fila["archivo"]
                self.assertEqual(datos, copia.read_bytes())
                self.assertEqual(fila["sha256_original"], fila["sha256_recuperado"])
                extra = 36 if fila["metodo"] == "Velo" else 28
                self.assertEqual(int(fila["bytes_paquete"]), len(datos) + extra)

    def test_ensayo_sintetico(self):
        medidas = ensayo()
        self.assertEqual(medidas["Recuperaciones verificadas"], 1000)
        self.assertEqual(medidas["Desplazamientos distintos"], medidas["Cifrados distintos"])
        self.assertLessEqual(medidas["Cifrados distintos"], 108)


if __name__ == "__main__":
    unittest.main()
