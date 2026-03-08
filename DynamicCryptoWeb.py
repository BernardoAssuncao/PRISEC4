

from flask import Flask, render_template_string, request, redirect, url_for
from Crypto.Random import get_random_bytes
from datetime import datetime
import base64
import os


from DymanicCore import DynamicSeedGenerator, CombinationHistory, AlgorithmPool, HybridProcessor

app = Flask(__name__)

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="pt">
<head>
    <meta charset="UTF-8">
    <title>DynamicCryptoWeb</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .container { max-width: 700px; margin: auto; }
        h1 { color: #2c3e50; }
        label { font-weight: bold; }
        input, select { margin-bottom: 10px; width: 100%; padding: 8px; }
        .result { background: #f4f4f4; padding: 15px; border-radius: 5px; margin-top: 20px; }
        .btn { background: #2980b9; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; }
        .btn:hover { background: #3498db; }
    </style>
</head>
<body>
<div class="container">
    <h1>Dynamic Crypto</h1>
    <form method="post">
        <label for="level">Nível de Segurança:</label>
        <select name="level" id="level">
            <option value="1">Nível 1</option>
            <option value="2">Nível 2</option>
            <option value="3">Nível 3</option>
            <option value="4">Nível 4</option>
        </select>
        <label for="method">Método de Acesso:</label>
        <select name="method" id="method">
            <option value="Guest">Guest</option>
            <option value="Basic">Basic</option>
            <option value="Advanced">Advanced</option>
            <option value="Admin">Admin</option>
        </select>
        <label for="packet_size">Tamanho do Pacote (MB):</label>
        <input type="number" step="0.1" min="0.1" max="100" name="packet_size" id="packet_size" value="1">
        <button class="btn" type="submit">Testar Encriptação</button>
    </form>
    {% if result %}
    <div class="result">
        <h2>Resultados</h2>
        <p><b>Combinação:</b> {{ result['combination'] }}</p>
        <p><b>Algoritmos:</b> {{ result['algorithms'] }}</p>
        <p><b>Tamanho Original:</b> {{ result['original_size'] }} bytes</p>
        <p><b>Tamanho Encriptado:</b> {{ result['encrypted_size'] }} bytes</p>
        <p><b>Tempo Encriptação:</b> {{ result['time_encrypt_ms']|round(2) }} ms</p>
        <p><b>Tempo Decriptação:</b> {{ result['time_decrypt_ms']|round(2) }} ms</p>
        <p><b>Tempo Total:</b> {{ result['total_time_ms']|round(2) }} ms</p>
        <p><b>Throughput:</b> {{ result['throughput_mbps']|round(2) }} MB/s</p>
        <p><b>Integridade:</b> {{ 'VÁLIDA' if result['integrity_valid'] else 'INVÁLIDA' }}</p>
        <p><b>Seed Hash:</b> {{ result['seed_hash'] }}</p>
        <p><b>Timestamp:</b> {{ result['timestamp'] }}</p>
    </div>
    {% endif %}
</div>
</body>
</html>
'''

combination_history = CombinationHistory(max_history=3)

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    if request.method == 'POST':
        try:
            level = int(request.form['level'])
            method = request.form['method']
            packet_size = float(request.form['packet_size'])
            packet_size_bytes = int(packet_size * 1024 * 1024)
            test_packet = get_random_bytes(packet_size_bytes)
            processor = HybridProcessor(combination_history=combination_history)
            result = processor.process_encryption_decryption(level, method, test_packet)
        except Exception as e:
            result = {'combination': 'ERRO', 'algorithms': [], 'original_size': 0, 'encrypted_size': 0,
                      'time_encrypt_ms': 0, 'time_decrypt_ms': 0, 'total_time_ms': 0, 'throughput_mbps': 0,
                      'integrity_valid': False, 'seed_hash': 'ERRO', 'timestamp': str(e)}
    return render_template_string(HTML_TEMPLATE, result=result)

if __name__ == '__main__':
    app.run(debug=True, port=5000)
