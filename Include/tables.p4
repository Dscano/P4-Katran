control table_ingress(inout headers_t hdr,
                          inout local_metadata_t local_metadata,
                          in psa_ingress_input_metadata_t standard_metadata,
                          inout psa_ingress_output_metadata_t ostd) {

    action forwarding(PortId_t port) {
        ostd.drop = false;
        ostd.egress_port = port;
        local_metadata.noHit = true;
    }

    table table_fwd {
        key = {
            hdr.v_ipv6.dst_addr  : ternary;
            hdr.v_ipv4.dst_addr  : ternary;
            hdr.v_ipv4.isValid() : exact;
            hdr.v_ipv6.isValid() : exact;
            local_metadata.isIPoIP : exact;
        }
        actions = {
            forwarding;
            NoAction;
        }
        const default_action = NoAction();
        size = 10;

    }

    apply {
        table_fwd.apply();
     }
}

control table_forward_encap(inout headers_t hdr,
                          inout local_metadata_t local_metadata,
                          in psa_ingress_input_metadata_t standard_metadata,
                          inout psa_ingress_output_metadata_t ostd) {

    ActionSelector(PSA_HashAlgorithm_t.CRC32, 128, 10) as1;
    ActionSelector(PSA_HashAlgorithm_t.CRC32, 128, 10) as2;

    // Like XDP_TX: the packet leaves on the port on which it arrived.
    action send_back() {
        ostd.drop = false;
        ostd.egress_port = (PortId_t) (PortIdUint_t) standard_metadata.ingress_port;
    }

    action forwarding_encap_v6(bit<128> ipv6_dst, bit<128> ipv6_src) {
        // The IPv6 fields are filled according to create_v6_hdr from encap_helpers.h
        hdr.encap_ipv6.setValid();
        hdr.encap_ipv6.version = 6;
        hdr.encap_ipv6.traffic_class = hdr.v_ipv6.traffic_class;
        hdr.encap_ipv6.flow_label = 0;
        hdr.encap_ipv6.len = hdr.v_ipv6.len + IPV6_MIN_HEAD_LEN;
        hdr.encap_ipv6.next_header = PROTO_IPV6;
        hdr.encap_ipv6.hop_limit = DEFAULT_TTL;
        hdr.encap_ipv6.dst_addr = ipv6_dst;
        hdr.encap_ipv6.src_addr = ipv6_src;
        send_back();
    }

    action forwarding_encap_v4(bit<32> ipv4_dst, bit<32> ipv4_src) {
        // The IPv4 fields are filled according to create_v4_hdr from encap_helpers.h
        hdr.encap_ipv4.setValid();
        hdr.encap_ipv4.version = 4;
        hdr.encap_ipv4.ihl = 5;
        hdr.encap_ipv4.tos = hdr.v_ipv4.tos;
        hdr.encap_ipv4.len = hdr.v_ipv4.len + IPV4_MIN_HEAD_LEN;
        hdr.encap_ipv4.identification = 0;
        hdr.encap_ipv4.flags = 0;
        hdr.encap_ipv4.frag_offset = 0;
        hdr.encap_ipv4.ttl = DEFAULT_TTL;
        hdr.encap_ipv4.protocol = PROTO_IPIP;
        hdr.encap_ipv4.dst_addr = ipv4_dst;
        hdr.encap_ipv4.src_addr = ipv4_src;
        send_back();
    }

    table table_fwd_encap_v4 {
        key = {
           hdr.v_ipv4.isValid():        exact;
           // The flow. The TOS must not be part of it, or a flow can change its server.
           hdr.v_ipv4.dst_addr:         selector;
           hdr.v_ipv4.src_addr:         selector;
           hdr.v_ipv4.protocol:         selector;
           local_metadata.l4_src_port:  selector;
           local_metadata.l4_dst_port:  selector;
        }
        actions = {
            forwarding_encap_v4;
            NoAction;
        }
        psa_implementation = as1;
        const default_action = NoAction();
        size = 10;

    }

    table table_fwd_encap_v6 {
        key = {
           hdr.v_ipv6.isValid():        exact;
           // The flow. The TOS must not be part of it, or a flow can change its server.
           hdr.v_ipv6.dst_addr:         selector;
           hdr.v_ipv6.src_addr:         selector;
           hdr.v_ipv6.next_header:      selector;
           local_metadata.l4_src_port:  selector;
           local_metadata.l4_dst_port:  selector;
        }
        actions = {
            forwarding_encap_v6;
            NoAction;
        }
        psa_implementation = as2;
        const default_action = NoAction();
        size = 10;
    }

    apply {
        table_fwd_encap_v4.apply();
        table_fwd_encap_v6.apply();
     }
}