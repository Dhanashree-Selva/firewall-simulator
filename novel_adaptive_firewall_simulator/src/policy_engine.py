import json
from pathlib import Path
FILE=Path(__file__).resolve().parents[1]/"data"/"firewall_rules.json"
DEFAULT=[
 {"name":"Allow HTTPS","protocol":"TCP","dst_port":"443","src_ip":"ANY","action":"ALLOW","priority":10},
 {"name":"Block Telnet","protocol":"TCP","dst_port":"23","src_ip":"ANY","action":"BLOCK","priority":20},
 {"name":"Alert SSH","protocol":"TCP","dst_port":"22","src_ip":"ANY","action":"ALERT","priority":30}]
def load_rules():
 if not FILE.exists(): save_rules(DEFAULT)
 return json.loads(FILE.read_text())
def save_rules(rules):
 FILE.write_text(json.dumps(rules,indent=2))
def evaluate_policy(row,rules):
 for x in sorted(rules,key=lambda z:int(z["priority"])):
  if (x["protocol"]=="ANY" or x["protocol"]==row["protocol"]) and (x["dst_port"]=="ANY" or x["dst_port"]==row["dst_port"]) and (x["src_ip"]=="ANY" or x["src_ip"]==row["src_ip"]):
   return x["action"],x["name"]
 return None,None
