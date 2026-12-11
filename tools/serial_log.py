#!/usr/bin/env python3
"""Print serial output for N seconds.
   serial_log.py /dev/ttyUSB0 30                 reset board, then log
   serial_log.py /dev/ttyUSB0 30 --no-reset      log without resetting
   serial_log.py /dev/ttyUSB0 10 --no-reset --send "status"   send a console command first
   commands: test red | test orange | ack | refresh | status | simfail on|off"""
import sys, time
import serial
port, secs = sys.argv[1], float(sys.argv[2])
reset = "--no-reset" not in sys.argv
s = serial.Serial(port, 115200, timeout=0.2)
if reset:
    s.dtr = False; s.rts = True; time.sleep(0.1); s.rts = False
if "--send" in sys.argv:
    time.sleep(0.3)
    s.write((sys.argv[sys.argv.index("--send") + 1] + "\n").encode())
end = time.time() + secs
while time.time() < end:
    line = s.readline()
    if line:
        sys.stdout.write(line.decode("utf-8", "replace")); sys.stdout.flush()
