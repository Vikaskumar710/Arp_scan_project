#!/usr/bin/env python
# coding: utf-8

# In[1]:


import ipaddress


# In[2]:


cidr = "192.168.1.0/24"


# In[3]:


my_network = ipaddress.ip_network(cidr, strict=False)


# In[4]:


for ips in my_network:
    print(ips)


# In[ ]:




