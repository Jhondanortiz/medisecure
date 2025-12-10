import hashlib
import os
import json
from datetime import datetime
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import base64

class MediSecureCrypto:
    """
    Sistema criptográfico para protección de datos médicos
    """
    
    def __init__(self, nombre_entidad):
        self.nombre = nombre_entidad
        self.clave_privada = None
        self.clave_publica = None
        self.directorio_claves = "claves_medisecure"
        self.directorio_archivos = "archivos_medicos"
        self._crear_directorios()
    
    def _crear_directorios(self):
        """Crea directorios necesarios para el sistema"""
        os.makedirs(self.directorio_claves, exist_ok=True)
        os.makedirs(self.directorio_archivos, exist_ok=True)
        print(f"[✓] Directorios creados para {self.nombre}")
    
    # ============================================
    # 1. HASH SHA-256/SHA-512 - INTEGRIDAD
    # ============================================
    
    def generar_hash_sha256(self, archivo_path):
        """
        Genera hash SHA-256 de un archivo médico
        Uso: Verificar integridad de historias clínicas
        """
        print(f"\n{'='*60}")
        print(f"[HASH SHA-256] Calculando hash del archivo...")
        print(f"{'='*60}")
        
        sha256_hash = hashlib.sha256()
        
        try:
            with open(archivo_path, "rb") as f:
                # Leer en bloques para archivos grandes
                for bloque in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(bloque)
            
            hash_resultado = sha256_hash.hexdigest()
            print(f"[✓] Archivo: {os.path.basename(archivo_path)}")
            print(f"[✓] SHA-256: {hash_resultado}")
            
            # Guardar hash en archivo de registro
            self._guardar_hash_registro(archivo_path, hash_resultado, "SHA-256")
            
            return hash_resultado
        except FileNotFoundError:
            print(f"[✗] Error: Archivo no encontrado")
            return None
    
    def generar_hash_sha512(self, archivo_path):
        """
        Genera hash SHA-512 de un archivo médico
        Mayor seguridad para archivos críticos
        """
        print(f"\n{'='*60}")
        print(f"[HASH SHA-512] Calculando hash del archivo...")
        print(f"{'='*60}")
        
        sha512_hash = hashlib.sha512()
        
        try:
            with open(archivo_path, "rb") as f:
                for bloque in iter(lambda: f.read(4096), b""):
                    sha512_hash.update(bloque)
            
            hash_resultado = sha512_hash.hexdigest()
            print(f"[✓] Archivo: {os.path.basename(archivo_path)}")
            print(f"[✓] SHA-512: {hash_resultado}")
            
            self._guardar_hash_registro(archivo_path, hash_resultado, "SHA-512")
            
            return hash_resultado
        except FileNotFoundError:
            print(f"[✗] Error: Archivo no encontrado")
            return None
    
    def verificar_integridad(self, archivo_path, hash_original, algoritmo="SHA-256"):
        """
        Verifica que un archivo no haya sido modificado
        Crítico para validar historias clínicas
        """
        print(f"\n{'='*60}")
        print(f"[VERIFICACIÓN] Comprobando integridad del archivo...")
        print(f"{'='*60}")
        
        if algoritmo == "SHA-256":
            hash_actual = self.generar_hash_sha256(archivo_path)
        else:
            hash_actual = self.generar_hash_sha512(archivo_path)
        
        if hash_actual == hash_original:
            print(f"[✓] INTEGRIDAD VERIFICADA: El archivo NO ha sido modificado")
            print(f"[✓] Hash coincide: {hash_actual[:32]}...")
            return True
        else:
            print(f"[✗] ALERTA: El archivo HA SIDO MODIFICADO")
            print(f"[✗] Hash original: {hash_original[:32]}...")
            print(f"[✗] Hash actual:   {hash_actual[:32]}...")
            return False
    
    def _guardar_hash_registro(self, archivo, hash_value, algoritmo):
        """Guarda registro de hash en archivo JSON"""
        registro_path = os.path.join(self.directorio_archivos, "registro_hashes.json")
        
        registro = {}
        if os.path.exists(registro_path):
            with open(registro_path, 'r') as f:
                registro = json.load(f)
        
        registro[os.path.basename(archivo)] = {
            "hash": hash_value,
            "algoritmo": algoritmo,
            "fecha": datetime.now().isoformat(),
            "entidad": self.nombre
        }
        
        with open(registro_path, 'w') as f:
            json.dump(registro, f, indent=4)
    
    # ============================================
    # 2. GENERACIÓN DE CLAVES RSA (PKI)
    # ============================================
    
    def generar_par_claves_rsa(self, tamano_bits=2048):
        """
        Genera par de claves pública/privada RSA
        Uso: Cifrado de comunicaciones médicas
        """
        print(f"\n{'='*60}")
        print(f"[RSA] Generando par de claves ({tamano_bits} bits)...")
        print(f"{'='*60}")
        
        # Generar clave privada
        self.clave_privada = rsa.generate_private_key(
            public_exponent=65537,
            key_size=tamano_bits,
            backend=default_backend()
        )
        
        # Obtener clave pública
        self.clave_publica = self.clave_privada.public_key()
        
        print(f"[✓] Claves RSA generadas exitosamente")
        print(f"[✓] Entidad: {self.nombre}")
        print(f"[✓] Tamaño: {tamano_bits} bits")
        
        # Guardar claves en archivos
        self._guardar_claves()
        
        return self.clave_privada, self.clave_publica
    
    def _guardar_claves(self):
        """Guarda claves en formato PEM"""
        # Guardar clave privada
        pem_privada = self.clave_privada.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        archivo_privada = os.path.join(
            self.directorio_claves, 
            f"{self.nombre}_privada.pem"
        )
        with open(archivo_privada, 'wb') as f:
            f.write(pem_privada)
        print(f"[✓] Clave privada guardada: {archivo_privada}")
        
        # Guardar clave pública
        pem_publica = self.clave_publica.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        archivo_publica = os.path.join(
            self.directorio_claves,
            f"{self.nombre}_publica.pem"
        )
        with open(archivo_publica, 'wb') as f:
            f.write(pem_publica)
        print(f"[✓] Clave pública guardada: {archivo_publica}")
    
    def cargar_clave_publica(self, nombre_entidad):
        """Carga clave pública de otra entidad"""
        archivo_publica = os.path.join(
            self.directorio_claves,
            f"{nombre_entidad}_publica.pem"
        )
        
        with open(archivo_publica, 'rb') as f:
            clave_publica = serialization.load_pem_public_key(
                f.read(),
                backend=default_backend()
            )
        
        print(f"[✓] Clave pública de '{nombre_entidad}' cargada")
        return clave_publica
    
    # ============================================
    # 3. CIFRADO HÍBRIDO (AES + RSA)
    # ============================================
    
    def cifrar_mensaje_hibrido(self, mensaje, clave_publica_destinatario):
        """
        Cifrado híbrido: AES-256 para el mensaje + RSA para la clave AES
        Esto permite cifrar mensajes de cualquier tamaño
        """
        print(f"\n{'='*60}")
        print(f"[CIFRADO HÍBRIDO] Cifrando mensaje...")
        print(f"{'='*60}")
        
        # 1. Generar clave AES aleatoria de 256 bits
        clave_aes = os.urandom(32)  # 256 bits
        
        # 2. Generar IV (vector de inicialización) aleatorio
        iv = os.urandom(16)
        
        # 3. Cifrar el mensaje con AES-256-CBC
        cipher = Cipher(
            algorithms.AES(clave_aes),
            modes.CBC(iv),
            backend=default_backend()
        )
        encryptor = cipher.encryptor()
        
        # Padding del mensaje para que sea múltiplo de 16 bytes
        mensaje_bytes = mensaje.encode('utf-8')
        padding_length = 16 - (len(mensaje_bytes) % 16)
        mensaje_padded = mensaje_bytes + bytes([padding_length] * padding_length)
        
        mensaje_cifrado_aes = encryptor.update(mensaje_padded) + encryptor.finalize()
        
        print(f"[✓] Mensaje cifrado con AES-256")
        print(f"[✓] Longitud original: {len(mensaje)} caracteres")
        
        # 4. Cifrar la clave AES con RSA
        clave_aes_cifrada = clave_publica_destinatario.encrypt(
            clave_aes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        print(f"[✓] Clave AES cifrada con RSA")
        
        # 5. Combinar todo y codificar en base64
        paquete = {
            'clave_aes_cifrada': base64.b64encode(clave_aes_cifrada).decode('utf-8'),
            'iv': base64.b64encode(iv).decode('utf-8'),
            'mensaje_cifrado': base64.b64encode(mensaje_cifrado_aes).decode('utf-8')
        }
        
        paquete_json = json.dumps(paquete)
        
        return paquete_json
    
    def descifrar_mensaje_hibrido(self, paquete_json):
        """
        Descifra un mensaje cifrado con el método híbrido
        """
        print(f"\n{'='*60}")
        print(f"[DESCIFRADO HÍBRIDO] Descifrando mensaje...")
        print(f"{'='*60}")
        
        if self.clave_privada is None:
            print("[✗] Error: No se ha cargado la clave privada")
            return None
        
        # 1. Extraer componentes del paquete
        paquete = json.loads(paquete_json)
        clave_aes_cifrada = base64.b64decode(paquete['clave_aes_cifrada'])
        iv = base64.b64decode(paquete['iv'])
        mensaje_cifrado = base64.b64decode(paquete['mensaje_cifrado'])
        
        # 2. Descifrar la clave AES con RSA
        clave_aes = self.clave_privada.decrypt(
            clave_aes_cifrada,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        print(f"[✓] Clave AES descifrada con RSA")
        
        # 3. Descifrar el mensaje con AES
        cipher = Cipher(
            algorithms.AES(clave_aes),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()
        
        mensaje_padded = decryptor.update(mensaje_cifrado) + decryptor.finalize()
        
        # 4. Quitar padding
        padding_length = mensaje_padded[-1]
        mensaje_bytes = mensaje_padded[:-padding_length]
        
        mensaje_texto = mensaje_bytes.decode('utf-8')
        
        print(f"[✓] Mensaje descifrado exitosamente")
        print(f"[✓] Longitud: {len(mensaje_texto)} caracteres")
        
        return mensaje_texto
    
    # ============================================
    # 4. CIFRADO DE CORREO ELECTRÓNICO
    # ============================================
    
    def cifrar_correo_medico(self, destinatario, asunto, cuerpo, nombre_archivo_salida):
        """
        Cifra un correo médico completo usando cifrado híbrido
        Simula envío seguro de resultados de laboratorio
        """
        print(f"\n{'='*60}")
        print(f"[CORREO CIFRADO] Preparando correo seguro...")
        print(f"{'='*60}")
        
        # Cargar clave pública del destinatario
        clave_publica_dest = self.cargar_clave_publica(destinatario)
        
        # Construir correo
        correo = {
            "de": self.nombre,
            "para": destinatario,
            "asunto": asunto,
            "cuerpo": cuerpo,
            "fecha": datetime.now().isoformat()
        }
        
        correo_json = json.dumps(correo, indent=2, ensure_ascii=False)
        
        print(f"[→] De: {self.nombre}")
        print(f"[→] Para: {destinatario}")
        print(f"[→] Asunto: {asunto}")
        
        # Cifrar correo con método híbrido
        correo_cifrado = self.cifrar_mensaje_hibrido(correo_json, clave_publica_dest)
        
        # Guardar correo cifrado
        archivo_correo = os.path.join(
            self.directorio_archivos,
            nombre_archivo_salida
        )
        
        with open(archivo_correo, 'w') as f:
            f.write(correo_cifrado)
        
        print(f"[✓] Correo cifrado guardado: {archivo_correo}")
        
        return archivo_correo
    
    def descifrar_correo_medico(self, archivo_correo):
        """
        Descifra un correo médico recibido
        """
        print(f"\n{'='*60}")
        print(f"[CORREO CIFRADO] Descifrando correo recibido...")
        print(f"{'='*60}")
        
        with open(archivo_correo, 'r') as f:
            correo_cifrado = f.read()
        
        correo_json = self.descifrar_mensaje_hibrido(correo_cifrado)
        correo = json.loads(correo_json)
        
        print(f"\n[📧] CORREO DESCIFRADO:")
        print(f"{'='*60}")
        print(f"De: {correo['de']}")
        print(f"Para: {correo['para']}")
        print(f"Asunto: {correo['asunto']}")
        print(f"Fecha: {correo['fecha']}")
        print(f"\nContenido:\n{correo['cuerpo']}")
        print(f"{'='*60}")
        
        return correo
    
    # ============================================
    # 5. SIMULACIÓN DE TRANSFERENCIA SSH
    # ============================================
    
    def simular_transferencia_ssh(self, archivo_local, servidor_destino, usuario):
        """
        Simula transferencia segura de archivo vía SSH
        En producción usaría: scp archivo usuario@servidor:/ruta
        """
        print(f"\n{'='*60}")
        print(f"[SSH TRANSFER] Simulando transferencia segura...")
        print(f"{'='*60}")
        
        # Calcular hash antes de transferencia
        hash_original = self.generar_hash_sha256(archivo_local)
        
        print(f"\n[→] Comando SSH simulado:")
        print(f"    scp -P 22 {archivo_local} {usuario}@{servidor_destino}:/medical_data/")
        print(f"\n[→] Estableciendo conexión SSH...")
        print(f"    ✓ Autenticación con clave pública")
        print(f"    ✓ Canal cifrado establecido (AES-256-CBC)")
        print(f"    ✓ Verificación de host completada")
        
        # Simular transferencia
        nombre_archivo = os.path.basename(archivo_local)
        archivo_remoto = f"remoto_{nombre_archivo}"
        archivo_remoto_path = os.path.join(self.directorio_archivos, archivo_remoto)
        
        # Copiar archivo (simulando transferencia)
        with open(archivo_local, 'rb') as f_origen:
            contenido = f_origen.read()
            with open(archivo_remoto_path, 'wb') as f_destino:
                f_destino.write(contenido)
        
        print(f"\n[✓] Transferencia completada")
        print(f"    Archivo origen: {archivo_local}")
        print(f"    Archivo destino: {servidor_destino}:/medical_data/{nombre_archivo}")
        print(f"    Bytes transferidos: {len(contenido)}")
        
        # Verificar integridad post-transferencia
        print(f"\n[→] Verificando integridad post-transferencia...")
        hash_remoto = self.generar_hash_sha256(archivo_remoto_path)
        
        if hash_original == hash_remoto:
            print(f"[✓] TRANSFERENCIA EXITOSA: Integridad verificada")
        else:
            print(f"[✗] ERROR: Archivo corrompido durante transferencia")
        
        return archivo_remoto_path


# ============================================
# DEMOSTRACIÓN DEL SISTEMA
# ============================================

def demo_medisecure():
    """
    Demostración completa del sistema criptográfico MediSecure
    """
    print("\n" + "="*80)
    print(" "*20 + "MEDISECURE - SISTEMA CRIPTOGRÁFICO")
    print(" "*15 + "Sistema de Seguridad para Historias Clínicas")
    print("="*80)
    
    # Crear entidades del sistema
    print("\n[PASO 1] Inicializando entidades del sistema...")
    dr_garcia = MediSecureCrypto("Dr_Garcia")
    paciente_maria = MediSecureCrypto("Paciente_Maria")
    
    # Generar claves para ambas entidades
    print("\n[PASO 2] Generando pares de claves RSA...")
    dr_garcia.generar_par_claves_rsa(2048)
    paciente_maria.generar_par_claves_rsa(2048)
    
    # Crear archivo de historia clínica
    print("\n[PASO 3] Creando historia clínica de prueba...")
    archivo_historia = os.path.join(dr_garcia.directorio_archivos, "historia_clinica_001.txt")
    with open(archivo_historia, 'w', encoding='utf-8') as f:
        f.write("""
        HISTORIA CLÍNICA - CONFIDENCIAL
        ================================
        Paciente: María González
        ID: HC-001-2025
        Fecha: 09/12/2025
        
        Diagnóstico: Hipertensión arterial leve
        Tratamiento: Enalapril 10mg cada 12 horas
        Próximo control: 15/01/2026
        
        Observaciones:
        - Presión arterial: 140/90 mmHg
        - Exámenes de laboratorio normales
        - Paciente responde bien al tratamiento
        """)
    print(f"[✓] Historia clínica creada: {archivo_historia}")
    
    # DEMOSTRACIÓN 1: Hash y verificación de integridad
    print("\n" + "="*80)
    print("[DEMO 1] HASH SHA-256/512 Y VERIFICACIÓN DE INTEGRIDAD")
    print("="*80)
    
    hash_sha256 = dr_garcia.generar_hash_sha256(archivo_historia)
    hash_sha512 = dr_garcia.generar_hash_sha512(archivo_historia)
    
    # Verificar integridad
    dr_garcia.verificar_integridad(archivo_historia, hash_sha256, "SHA-256")
    
    # DEMOSTRACIÓN 2: Cifrado de correo médico
    print("\n" + "="*80)
    print("[DEMO 2] CIFRADO DE CORREO ELECTRÓNICO MÉDICO (HÍBRIDO)")
    print("="*80)
    
    correo_cifrado = dr_garcia.cifrar_correo_medico(
        destinatario="Paciente_Maria",
        asunto="Resultados de Exámenes de Laboratorio",
        cuerpo="""Estimada María,

Sus exámenes de laboratorio han llegado y todos los resultados están dentro de los rangos normales:

- Glicemia: 95 mg/dL (Normal: 70-100)
- Colesterol total: 180 mg/dL (Normal: <200)
- Triglicéridos: 120 mg/dL (Normal: <150)

Puede continuar con su tratamiento actual.

Saludos cordiales,
Dr. García""",
        nombre_archivo_salida="correo_resultados_lab.enc"
    )
    
    # Paciente descifra el correo
    paciente_maria.descifrar_correo_medico(correo_cifrado)
    
    # DEMOSTRACIÓN 3: Transferencia SSH simulada
    print("\n" + "="*80)
    print("[DEMO 3] TRANSFERENCIA SEGURA VÍA SSH (SIMULADO)")
    print("="*80)
    
    dr_garcia.simular_transferencia_ssh(
        archivo_local=archivo_historia,
        servidor_destino="medisecure-cloud.com",
        usuario="dr.garcia"
    )
    
    print("\n" + "="*80)
    print(" "*25 + "DEMOSTRACIÓN COMPLETADA")
    print("="*80)
    print("\n[✓] Todos los componentes del sistema funcionan correctamente")
    print("[✓] Archivos generados en directorios:")
    print(f"    - Claves: {dr_garcia.directorio_claves}/")
    print(f"    - Archivos: {dr_garcia.directorio_archivos}/")
    print("\n[INFO] Este sistema usa CIFRADO HÍBRIDO (AES-256 + RSA-2048)")
    print("       - AES-256: Cifra mensajes de cualquier tamaño (rápido)")
    print("       - RSA-2048: Cifra la clave AES (seguro)")
    print("       - Usado por: TLS/SSL, PGP, S/MIME, WhatsApp, Signal")


if __name__ == "__main__":
    demo_medisecure()