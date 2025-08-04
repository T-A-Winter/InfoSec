scanned subnet with nmap -sn 10.130.50.0/24

Found first open tcp port at 10.130.50.102:2222
send a nc to it -> responded with flag

10.130.50.121 is a server on port 8080. Maybe there is also a flag?

Found second flag at 10.130.50.164:9999

thrid flag found on the server by sending a http request for the index page.
echo -e "GET /index.html HTTP/1.1\r\nHost: 10.130.50.121\r\n\r\n" | nc 10.130.50.121 8080

also recieved my rick roll. 

Last flag could be at the hotline.

Doing udp scan on whole network.

Found the server 10.130.50.97 with the open udp port 5060.
Sended a http empty http get request to it over udp and got the flag as response. 

Programmed the Dissector befor going to the next stages. 

Listen to the network and saw that bob is communicationg in the leak protocal with a server. 
Found a Flag in the frames. 

Wrote a python script to log into the server as bob since the credentials where in plain text in the leak protocal

Asked for the files as bob - realized that bob has not rights to read the files.

Read the specifications of this stage and saw that I need to log in as the admin.
Brute forced the OTP. 
Got the flag for login in as admin.
Asked the server for all the files.

Read the files. And found 2 more flags.
Saw a large file where i suspected that there is also a flag. 

Asked for more bytes than the server told me that the file has.
Got rickrolled again but got the flag.

The end.
