import os
import json
import logging

from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

#TODO - Need to check what the logging requirements for the STIG are
logging.basicConfig(level=logging.DEBUG,
                    format='%(asctime)s %(levelname)s %(name)s %(threadName)s : %(message)s',
                    handlers=[
                        logging.FileHandler("/app/logs/flask_app.log"),
                        logging.StreamHandler()
                    ])

AUDIT_LOG = "/app/logs/audit.log"


@app.route('/')
def index():
    return render_template('index.html')


#TODO - This obviously needs to be locked down to admins only before it goes anywhere near real audit data
@app.route('/logs')
def view_logs():
    entries = []
    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            for line in f:
                entries.append(json.loads(line))  # TODO - /ingest below doesn't actually write JSON, this will blow up once there's real data

    return render_template('logs.html', entries=entries)


#TODO - Need to check who/what is allowed to write audit events - currently wide open
@app.route('/ingest', methods=['POST'])
def ingest():
    event = request.form.get('event')

    if not event:
        return jsonify({"error": "No event supplied"}), 400

    with open(AUDIT_LOG, 'a') as f:
        f.write(event + '\n')  # TODO - should be structured/JSON and hash-chained, this is just a raw string appended

    app.logger.info(f"Ingested audit event: {event}")

    return jsonify({"status": "recorded"}), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0')
