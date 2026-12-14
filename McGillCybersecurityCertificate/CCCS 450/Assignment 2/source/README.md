**\*\*Lab Set Up Requirements\*\*** 



&#x09;**- Python 3.11 or later**

&#x09;**- cryptography 41.0.0 or later**

&#x09;**- pytest 7.0.0 or later**





**\*\*Part 2\*\***



**Run the following in a terminal (from the source file):**

**```**

**cd final**

**python3 setup\_keys.py**

**python3 server.py**



**```**

**On a second terminal, run the following:**

**```**

**python3 client.py**

**```**



**\*\*Part 3\*\***

**Run the following in a terminal (only part 3 should be run from final\_replay directory which contains the weakened protocol):**

**```**

**cd ../final\_replay**

**python3 python3 setup\_keys.py**

**python3 -m pytest -vv -s replay.py**

**```**







**\*\*Part 4\*\***



**On a terminal, run:**

**```**

**cd ../final**

**python3 setup\_keys.py**

**python3 -m pytest tests/test\_assignment2.py -v --junitxml=evidence/test-report.xml**

**```**

