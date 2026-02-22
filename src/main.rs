//
// packet-sniffer
// 24/12/2025
// use raw sockets to use network interface in promiscuous mode
// then just recv in a loop
//
// Goal: Simple software based packet sniffer, similar to tcpdump
//
// todo:
// - Proper implementation of filters
// - More types for packets 
// - save to pcap file
// - Ideally one file per protocol 
extern crate pnet;
use pnet_datalink::interfaces;
use pnet::datalink::Channel::Ethernet;
use pnet::datalink::channel;
use pnet::packet::ethernet::{EthernetPacket, EtherTypes};
use pnet::packet::{Packet, PacketSize};
use pnet::packet::icmp::IcmpPacket;
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::ip::IpNextHeaderProtocols;
use std::env;   

fn main() { 
    let args: Vec<String> = env::args().collect();

    // Very basic arg parse
    // todo: atm this is case sensitive, ie, if u enter "ipv4" it will filter everything,
    // because the type we are comparing to is "Ipv4". Ideally this shouldn't matter
    if args.len() < 2 {
        println!("No options selected");
    }
    if args[1] == "h" || args[1] == "-h" || args[1] == "help" {
        println!("Usage: pack_sniffer_rust [filter]");
        return ();
    }
    // let filter = args[1].clone();

    println!("Packet sniffer tool");
    
    // Get the default interface: 
    let every_interface = interfaces();
        // search for it
    let default_interface = every_interface
        .iter()
        .find(|e| e.is_up() && !e.is_loopback() && !e.ips.is_empty());
     
    let interface = match default_interface {
        Some(interface) =>  interface,
        None => panic!("Couldn't find an interface... "),
    };
    println!("Interface: [{}].", interface.name);
    // Create a channel dealing with datalink (layer 2) packets:
    let (_tx, mut rx) = match channel(&interface, Default::default()) {
        Ok(Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => panic!("unhandled channel type"),
        Err(e) => panic!("An error occurred:, {}", e)
    };

    println!("Scanning..."); 
    // next we want some loop to go over every packet received 
    loop {
        match rx.next() {
            Ok(packet) => {
                let read_packet = EthernetPacket::new(packet).unwrap();
                let packet_type = read_packet.get_ethertype();
                println!("========================");
                println!("Ethernet type: {}", packet_type);
                println!("Packet destination: {}", read_packet.get_destination());
                println!("Packet source: {}", read_packet.get_source());
                println!("========================");
                // first test: Ipv4 -> ICMP
                if packet_type == EtherTypes::Ipv4 {
                     let ipv4_packet = read_packet.payload();
                     let read_packet =  Ipv4Packet::new(ipv4_packet).unwrap();
                     println!("Packet size: {}", read_packet.packet_size());
                     println!("Version: {}", read_packet.get_version());   
                     println!("IHL (Internet Header Length): {}, bytes: {}", read_packet.get_header_length(), read_packet.get_header_length()*4);
                     println!("TOS (dscp): {}", read_packet.get_dscp());
                     println!("Total length: {}", read_packet.get_total_length());
                     println!("Identification: {}", read_packet.get_identification());
                     println!("Flags: {}", read_packet.get_flags());
                     println!("Fragment offset: {}", read_packet.get_fragment_offset());
                     println!("TTL: {}", read_packet.get_ttl());
                     let next_protocol_type = read_packet.get_next_level_protocol();
                     println!("Protocol: {}", read_packet.get_next_level_protocol());
                     println!("Checksum: {}", read_packet.get_checksum());
                     println!("Source: {}", read_packet.get_source());
                     println!("Destination: {}", read_packet.get_destination());
                     println!("Options: {:?}", read_packet.get_options());
                     // Data:
                     if next_protocol_type == IpNextHeaderProtocols::Icmp {
                         let payload = read_packet.payload();
                         let icmp_packet = IcmpPacket::new(payload).unwrap();
                         println!("ICMP type: {:?}", icmp_packet.get_icmp_type());
                         println!("ICMP code: {:?}", icmp_packet.get_icmp_code());
                         println!("ICMP checksum: {}", icmp_packet.get_checksum());
                     }   
                }
            } 
            Err(e) => {
                panic!("error occurred: {}", e);
            }
        }   
        // Next thing would be we want to have a function that reads the packet depending on the 
        // ethertype; ie ARP, ipv4, ipv6 etc
        // ideally theres a thing like ArpPacket::new(packet).unwrap() 
    }
}

