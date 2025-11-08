from scapy.all import rdpcap , IP,ICMP, TCP,ARP
import sys


filenames = sys.argv
if len(filenames) < 3:
     raise Exception("Not enough Arguments")
packets = rdpcap(filenames[2])
IP_addy = "192.168.122."


def CheckEgress(packet):
    

    if IP not in packet: # check if not IP
        if ARP in packet: # if its ARP then keep otherwise drop
            return "yes"
        return "no"
    source = packet[IP].src # get Ip of source
    dest = packet[IP].dst # get Ip of dest
    source_check = IP_addy in source # check if source for subnet
    dest_check = IP_addy in dest # check if dest from subet
    if (source_check and dest_check) or (not source_check and not dest_check): # drop if both source and dest from subnet or drop if both are not

        return "no"

    return "yes" # default case
  
    
def Optioni(packets): # goes over all packets and call function to see to drop
    count = 0
    for packet in packets:
        result = CheckEgress(packet)
        print(result)
        if result == "no":
            count += 1
    #print(f"The Count is {count}")
         
   

    

def CheckPingAttack(packet): # check if packet fragment over the max limit of 65535
    
    if IP in packet:
        offset = packet[IP].frag * 8
        fragment_size = packet[IP].len - packet[IP].ihl *4
        return "no" if (offset + fragment_size > 65535) else "yes"

            
def CheckSmurfAttack(packet): # check if packet trying to ping Broadcast channel
    try: 
        if packet[ICMP].type == 8:
            return  "no" if packet[IP].dst == "192.168.122.255" else "yes"           
    except:
        return "yes"


def Optionj(packets): # goes over each packet checks if smurf or ping
    count = 0
    for packet in packets:
        keep = "yes"
        try:
            if packet.proto == 1:
                keep = CheckSmurfAttack(packet)
                if keep == "yes":
                    keep = CheckPingAttack(packet)          
            # else:
            #    keep = "yes"
        except:
            # keep = "yes"
            pass
        print(keep) 
        if keep == "no":
            count += 1
    # print(f"The count is {count}")


def CheckSYN(packet,dic): # checks if over 10 connections are made that are not completed 
    flag = packet[TCP].flags
    dest = packet[IP].dst
    if dest not in dic:
        dic[dest] = 0
        
    match flag:
        
        case "SA":
            pass
        case "S":
            dic[dest] += 1
        case _:
            if dic[dest] > 0:
                dic[dest] -=1
    if dic[dest] > 10:
        return "no"
    else: 
        return "yes"


    
def Optionk(packets):
    dic = {}
    count = 0
    for packet in packets:
        if TCP in packet:
            source = IP_addy in packet[IP].src
            dest = IP_addy in packet[IP].dst
            if (not source and dest):
                result = CheckSYN(packet,dic)
                print(result)
                if result == "no":
                    count +=1
                
        else:
            print("yes")
    # print(f"COUNT is {count}")
            



if "__main__" == __name__:
    print(filenames[0])
    
    match filenames[1]:
        case "-i":
            Optioni(packets)
        case "-j":
            Optionj(packets)

        case "-k":
            Optionk(packets)
        case _:
            print("Failed to pick a vaild option")
    
