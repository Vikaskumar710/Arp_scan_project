#!/usr/bin/env python
# coding: utf-8

# In[1]:


import scapy.all as scapy
import socket
import threading
import nmap
import ipaddress
import tkinter as tk
from tkinter import ttk, scrolledtext
from queue import Queue

# ------------------------------------------------------------------------------------------------------------------------------------
def get_os(ip_address):
    """
    Detects the OS of a discovered system using Nmap.
    Returns 'Unknown' if the scan is unsuccessful.
    """
    try:
        nm = nmap.PortScanner()
        nm.scan(hosts=ip_address, arguments='-O -p 22,80,443')

        if ip_address in nm.all_hosts():
            if 'osmatch' in nm[ip_address]:
                os_matches = nm[ip_address]['osmatch']
                if os_matches:
                    os_name = os_matches[0]['osclass'][0]['osfamily']
                    return os_name

    except Exception:
        return "Unknown"

    return "Unknown"

# ------------------------------------------------------------------------------------------------------------------------------------
def scan(ip, result_queue):
    """
    Performs ARP scan and OS detection.
    """
    arp_request = scapy.ARP(pdst=ip)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = broadcast / arp_request
    answer = scapy.srp(packet, timeout=1, verbose=False)[0]

    clients = []
    for client in answer:
        client_info = {'IP': client[1].psrc, 'MAC': client[1].hwsrc}
        try:
            hostname = socket.gethostbyaddr(client_info['IP'])[0]
            client_info['Hostname'] = hostname
        except socket.herror:
            client_info['Hostname'] = 'Unknown'

        client_info['OS'] = get_os(client_info['IP'])

        clients.append(client_info)
    result_queue.put(clients)

# ------------------------------------------------------------------------------------------------------------------------------------
class NetworkScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Network Scanner")
        self.geometry("700x500")

        self.create_widgets()

    def create_widgets(self):
        # Frame for input and button
        input_frame = ttk.Frame(self, padding="10")
        input_frame.pack(fill="x")

        # Label and Entry for IP address
        ttk.Label(input_frame, text="Enter network IP address:").pack(side="left", padx=(0, 5))
        self.ip_entry = ttk.Entry(input_frame, width=30)
        self.ip_entry.pack(side="left", padx=(0, 10))

        # Scan button
        self.scan_button = ttk.Button(input_frame, text="Start Scan", command=self.start_scan)
        self.scan_button.pack(side="left")

        # Treeview to display results in a table
        self.tree = ttk.Treeview(self, columns=("IP", "MAC", "Hostname", "OS"), show="headings")
        self.tree.heading("IP", text="IP")
        self.tree.heading("MAC", text="MAC")
        self.tree.heading("Hostname", text="Hostname")
        self.tree.heading("OS", text="OS")

        # Set column widths
        self.tree.column("IP", width=120)
        self.tree.column("MAC", width=150)
        self.tree.column("Hostname", width=150)
        self.tree.column("OS", width=120)

        self.tree.pack(fill="both", expand=True, padx=10, pady=10)

        # Status Label
        self.status_label = ttk.Label(self, text="Ready to scan...", relief="sunken", anchor="w")
        self.status_label.pack(side="bottom", fill="x")

    def start_scan(self):
        cidr = self.ip_entry.get()
        if not cidr:
            self.status_label.config(text="Please enter a valid IP address.")
            return

        # Clear previous results
        for row in self.tree.get_children():
            self.tree.delete(row)

        self.status_label.config(text="Scanning in progress...")
        self.scan_button.config(state="disabled")

        # Start the scan in a separate thread to keep the GUI responsive
        scan_thread = threading.Thread(target=self.run_scan, args=(cidr,))
        scan_thread.start()

    def run_scan(self, cidr):
        results_queue = Queue()
        threads = []
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            for ip in network.hosts():
                thread = threading.Thread(target=scan, args=(str(ip), results_queue))
                threads.append(thread)
                thread.start()

            for thread in threads:
                thread.join()

            all_clients = []
            while not results_queue.empty():
                all_clients.extend(results_queue.get())

            self.after(0, self.update_gui_with_results, all_clients)

        except ValueError:
            self.after(0, lambda: self.status_label.config(text="Invalid IP address format."))

        finally:
            self.after(0, lambda: self.scan_button.config(state="normal"))

    def update_gui_with_results(self, results):
        if not results:
            self.status_label.config(text="No hosts found.")
            return

        for client in results:
            self.tree.insert("", "end", values=(client['IP'], client['MAC'], client['Hostname'], client['OS']))

        self.status_label.config(text=f"Scan complete. Found {len(results)} hosts.")

# ------------------------------------------------------------------------------------------------------------------------------------
if __name__ == '__main__':
    app = NetworkScannerGUI()
    app.mainloop()


# In[ ]:




