#!/usr/bin/env python
# coding: utf-8

# In[6]:


import threading


# In[7]:


from queue import Queue


# In[9]:


import time


# In[11]:


def function(items , fifo_q):
    time.sleep(5)
    fifo_q.put(items)

fifo_q = Queue()
threads = []
for i in range(5):
    t = threading.Thread(target=function , args=(i, fifo_q))
    t.start()
    threads.append(t)

for t in threads:
    t.join()

while not fifo_q.empty():
    print(fifo_q.get())


# In[ ]:




