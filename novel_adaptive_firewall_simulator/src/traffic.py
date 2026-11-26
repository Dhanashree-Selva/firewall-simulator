import pandas as pd
def demo_traffic():
 return pd.DataFrame([
 {"src_ip":"192.168.1.10","dst_ip":"192.168.1.20","protocol":"TCP","dst_port":443,"flow_duration":1200,"packets_per_sec":12,"bytes_per_sec":1800},
 {"src_ip":"10.0.0.55","dst_ip":"192.168.1.20","protocol":"TCP","dst_port":23,"flow_duration":500,"packets_per_sec":4,"bytes_per_sec":400},
 {"src_ip":"172.16.0.8","dst_ip":"192.168.1.20","protocol":"UDP","dst_port":9999,"flow_duration":50,"packets_per_sec":950,"bytes_per_sec":90000},
 {"src_ip":"192.168.1.12","dst_ip":"192.168.1.20","protocol":"TCP","dst_port":80,"flow_duration":900,"packets_per_sec":18,"bytes_per_sec":2500}])
def normalize(df):
 cols=["src_ip","dst_ip","protocol","dst_port","flow_duration","packets_per_sec","bytes_per_sec"]
 df=df.copy()
 for c in cols:
  if c not in df: df[c]="0.0.0.0" if c in ["src_ip","dst_ip"] else ("TCP" if c=="protocol" else 0)
 df["protocol"]=df.protocol.astype(str).str.upper()
 for c in ["dst_port","flow_duration","packets_per_sec","bytes_per_sec"]: df[c]=pd.to_numeric(df[c],errors="coerce").fillna(0)
 df["dst_port"]=df.dst_port.astype(int).astype(str)
 return df[cols]
