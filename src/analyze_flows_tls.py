from multi_agent.common.utils import count_flows,get_flow,count_tokens

from pathlib import Path
import sys
BASE_DIR = Path(__file__).resolve().parent
DATASET_DIR = BASE_DIR.parent / "data" / "tls_termination_events" / "traffic_exercises"
def get_events_file(base_path: str = DATASET_DIR) -> dict:

    base_dir = Path(base_path)
    
    # Output dict
    pcap_map = {}

    if not base_dir.is_dir():
        print(f"The base directory was not found", file=sys.stderr)
        return pcap_map

    for event_dir in base_dir.iterdir():
        if event_dir.is_dir():
            pcap_files = list(event_dir.glob("*.pcap"))
            
            if pcap_files:
                rel_path = DATASET_DIR / event_dir.name / pcap_files[0].name
                pcap_map[event_dir.name] = rel_path
            else:
                print(f"No .pcap file found in {event_dir}", file=sys.stderr)

    return pcap_map

if __name__ == "__main__":
    paths = get_events_file()

    for event_id, pcap_path in paths.items():
        num_flows = count_flows(pcap_path)
        print(f"Event ID: {event_id}, Pcap Path: {pcap_path}, Number of Flows: {num_flows}")
        tot = 0
        for stream_id in range(num_flows):
            flow_text = get_flow(pcap_path, stream_id)
            if flow_text:
                tot += count_tokens(flow_text)
        print(f"Total tokens in flow {event_id}: {tot}")