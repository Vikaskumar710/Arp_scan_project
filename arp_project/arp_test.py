#!/usr/bin/env python
# coding: utf-8

# In[1]:


import scapy.all as scapy


# In[2]:


import socket


# In[3]:


def Arpscan(ip):
    arp_request = scapy.arp(pdst=ip)
    ether_broadcast = scapy.ether(dst='ff:ff:ff:ff:ff:ff')
    arp_packet = ether_broadcast/arp_request
    answer = scapy.srp(arp_packet , timeout=1 , verbose=False)[0]


# In[ ]:




