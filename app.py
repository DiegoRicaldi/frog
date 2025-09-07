import os
import json
import hashlib
import requests
from flask import Flask, request, render_template
from werkzeug.utils import secure_filename
import pefile
import subprocess

# --- Configuración de Flask ---
app = Flask(__name__)
UPLOAD_FOLDER = 'uploads'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# --- API Key de VirusTotal ---
VIRUSTOTAL_API_KEY = "cfaf5fe67f93591e486252bed2a4933390f333fc5fd0c9dfabd865d57cd19f0b"

# --- Funciones de análisis ---

def analyze_file(file_path):
    """Ejecuta Detect It Easy (DIE) y devuelve resultado JSON o crudo."""
    try:
        result = subprocess.run(
            ["diec", file_path, "--json"],  # Cambia 'diec' si tu ejecutable es distinto
            capture_output=True, text=True
        )
        raw_output = result.stdout

        # Quitar cualquier línea que no sea JSON al inicio
        json_start = raw_output.find("{")
        if json_start != -1:
            raw_output = raw_output[json_start:]

        try:
            parsed = json.loads(raw_output)
        except json.JSONDecodeError:
            parsed = {"raw": raw_output}

        return parsed
    except Exception as e:
        return {"raw": f"DIE fallo: {str(e)}"}

def analyze_pefile(file_path):
    """Analiza archivo con PEfile y devuelve secciones, imports y entropía."""
    try:
        pe = pefile.PE(file_path)
        pe_info = {
            "sections": [],
            "imports": []
        }

        for section in pe.sections:
            pe_info["sections"].append({
                "name": section.Name.decode(errors='ignore').rstrip('\x00'),
                "virtual_address": hex(section.VirtualAddress),
                "size": section.SizeOfRawData,
                "entropy": round(section.get_entropy(), 4)
            })

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                pe_info["imports"].append({
                    "dll": entry.dll.decode(errors='ignore'),
                    "functions": [func.name.decode(errors='ignore') for func in entry.imports if func.name]
                })

        return pe_info
    except Exception as e:
        return {"error": str(e)}

def get_file_sha256(file_path):
    """Calcula el hash SHA256 de un archivo."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()

def analyze_virustotal(file_path):
    """Consulta VirusTotal usando SHA256 para evitar subir duplicados."""
    url = "https://www.virustotal.com/api/v3/files/{}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    sha256 = get_file_sha256(file_path)

    try:
        response = requests.get(url.format(sha256), headers=headers)
        response.raise_for_status()
        data = response.json()

        stats = data["data"]["attributes"]["last_analysis_stats"]
        malicious_count = stats.get("malicious", 0)

        labels = []
        for av_name, av_info in data["data"]["attributes"]["last_analysis_results"].items():
            if av_info["category"] == "malicious":
                labels.append({"antivirus": av_name, "label": av_info["result"]})

        return {"malicious_count": malicious_count, "entries": labels}

    except requests.exceptions.RequestException as e:
        return {"error": f"Error consultando VirusTotal: {str(e)}"}
    except Exception as e:
        return {"error": str(e)}

# --- Rutas de Flask ---

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    if request.method == 'POST':
        file = request.files.get('file')
        if file:
            filename = secure_filename(file.filename)
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            try:
                file.save(file_path)
            except OSError:
                file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename.replace(":", "_"))
                file.save(file_path)

            die_result = analyze_file(file_path)
            pe_result = analyze_pefile(file_path)
            vt_result = analyze_virustotal(file_path)

            result = {
                "detects": die_result.get("detects", []),
                "raw": die_result.get("raw", str(die_result)),
                "pefile": pe_result,
                "virustotal": vt_result
            }

            file.close()
            try:
                os.remove(file_path)
            except:
                pass

    return render_template("index.html", result=result)

# --- Main ---
if __name__ == '__main__':
    app.run(debug=True)
