from pathlib import Path


def test_pcap2hashcat_stays_where_hashcat_links_to_it():
    assert (Path(__file__).resolve().parents[2] / "scripts" / "sae" / "pcap2hashcat.py").is_file()
