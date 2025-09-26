#!/usr/bin/env python
# coding: utf-8

# In[8]:


import socket


# In[17]:


my_ipaddr = '192.168.1.33'


# In[19]:


try:
    hostname_lookup = socket.gethostbyaddr('my_ipaddr')
    print(f"Hostname resolved for {my_ipaddr}: {hostname_lookup}")
except socket.herror:
    print(f"hostname unknown for {my_ipaddr}")
except socket.gaierror as e:
      print(f"Hostname unknown for {my_ipaddr}. Error: {e}")


# In[ ]:




