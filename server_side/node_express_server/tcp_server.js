/*
 * ============================================================
 *  DEPRECATED — This file is kept for reference only.
 *
 *  Use server.js instead, which provides:
 *    - Length-prefixed binary frame protocol
 *    - Express HTTP dashboard on port 3000
 *    - Clean TCP handling compatible with the ESP32 example
 *
 *  This old server used a custom multi-stage AUTH handshake
 *  that is no longer used by the current Arduino examples.
 * ============================================================
 */

const net = require('net');
const crypto = require('crypto');
var fs = require('fs');
const atob = require('atob');
const HOST_ADDR = '0.0.0.0'; // Configuration parameters
const TCP_PORT = 2096; //encrypted port
const streamcipher = require('./backend/streamcipher.js');
const { exit } = require('process');



const onClientConnected = function (sock) { // this is an old server code - left here for reference only


    let remoteAddress = sock.remoteAddress;// + ':' + sock.remotePort;
    //console.log('new client connected: %s', remoteAddress);

    let idle_count = 0;



    let crypter = new streamcipher.StreamCrypt();

    //sock.write(crypter.enc_char("a"));  //send one char only

    let user_token = null;
    let node_token = null;
    let user_secret_real = null;
    let in_data = "";

    let flag = 1;
    let init_check = false;

    sock.on('data', function (data) {

        if (flag == 1) //check auth and encryption flag 
        {
            in_data += data.toString();
            let auth_ind = in_data.indexOf("AUTH=");
            let end_comma = in_data.indexOf(";");
            let enc_st_ind = in_data.indexOf("\b\r");
            if (enc_st_ind >= 0) {
                if ((enc_st_ind > end_comma) && (end_comma > auth_ind))  //IDN auth
                {
                    user_token = in_data.slice(auth_ind + 5, end_comma).trim();
                    if ((user_token.length == 24) && (!/[^a-z0-9]/.test(user_token))) {
                        //console.log("USER", user_token);
                        user_secret_real = user_api_secret(user_token);
                        if ((user_secret_real) && (user_secret_real.length > 2)) {
                            crypter.SetKey(user_secret_real);
                            crypter.dec_start();


                            flag = 2;

                            in_data = "";
                        }
                        else { sock.write("ERROR: Wrong User Token"); flag = -1; api_log('API USAGE ERROR: Wrong User Token. \t' + in_data);}
                    }
                    else { sock.write("ERROR: Invalid User Token"); flag = -1; api_log('API USAGE ERROR: Invalid User Token. \t' + in_data);}
                }
                else flag = -1;
            }
            else if (in_data.length > 30) flag = -1;
        }
        else if (flag == 2)
        {
            in_data += String(crypter.decString(data));
            if(!init_check)
            {
                if(in_data.indexOf('&\b')>=0)
                {
                    let tm_mills = parseInt(in_data.slice(0, in_data.indexOf('_')));
                    let tm_sync = parseInt(in_data.slice(in_data.indexOf('_')+1, in_data.indexOf('&')));
                    let t_now = new Date().getTime()/1000;
                    if(isNaN(tm_mills) || isNaN(tm_sync) || ((tm_sync!=0) && (Math.abs(t_now - tm_sync)>60)) || ((tm_sync==0) && (tm_mills<1000)) )
                    {
                        console.log("Encryption RTC error:", tm_mills, tm_sync, t_now, "user:", user_token);
                        api_log('API USAGE ERROR: Encryption RTC error for user \t' + user_token);
                        flag = 0; sock.write("\n*ERROR: Invalid Time #~E\n\b");
                    }
                    else 
                    {
                        init_check = true;
                        in_data = in_data.slice(in_data.indexOf('&\b')+2);
                    }
                }
                else if (in_data.length >= 50) { flag = 0; }
            }

            if(init_check)
            {
                let head_end = in_data.indexOf(";\n");
                if((head_end>0) && (head_end<24))   //secret length must be less than 24, IDN command
                {
                    let user_secret_rx = in_data.slice(0, head_end).trim();
                    if (user_secret_rx == user_secret_real) {
                        flag = 4;
                        crypter.enc_start(); sock.write('\b\r');
                        in_data = in_data.slice(head_end+2);
                        data = "";
                    }
                    else {
                        flag = 0;
                        sock.write("\n*ERROR: Wrong Secret\n\b");
                        api_log('API USAGE ERROR: Wrong secret for user\t' + user_token);
                    }
                }
                else if(head_end==24) //regular node commands
                {
                    node_token = in_data.slice(0, head_end).trim();

                    if ((node_token.length == 24) && (!/[^a-zA-Z0-9_]/.test(node_token))) {
                        crypter.enc_start(); sock.write('\b\r'); //send encryption start indication flag
                        in_data = in_data.slice(head_end + 2);
                        if (in_data[0] == '\r') in_data = in_data.slice(1);
                        if (in_data[0] == '\n') in_data = in_data.slice(1);
                        flag = 3;
                        data = "";
                        //console.log("node_token_rx:", node_token);
                    }
                    else { flag = 0; sock.write("\n*ERROR: Invalid NT #~T\n\b"); api_log('API USAGE ERROR: Invalid NT = \t' + node_token); }
                }
                else if(head_end>24)
                {
                    flag = 0; sock.write("\n*ERROR: Invalid Auth #~T\n\b");
                    api_log('API USAGE ERROR: Invalid Auth by user\t' + user_token + ", input="+ in_data);
                }
            }
            else if (in_data.length >= 50) { flag = 0; sock.write("\n*ERROR: Corrupt AUTH\n\b"); api_log('API USAGE ERROR: Corrupt AUTH. Input: \t' + in_data);}

           
            
        } //flag == 2 end

        else if (flag == -1)
        {
            sock.destroy();
            flag = 0;
        }
        else if (flag == 0)    //set 0 to keep idle for a while before disconnecting
        {
            idle_count++;
            if (idle_count > 10) flag = -1;
        }


        if(flag==4)     //part 2 of IDN commanad
        {
            in_data += String(crypter.decString(data));
            let line_end = in_data.indexOf('\n\n');
            
        }

        else if ((flag == 3) && (node_token !== null)) { //regular command
            in_data += String(crypter.decString(data));

            while (in_data.indexOf('\n') >= 0) {
                let end_c = in_data.indexOf('\n');

            }
        }
    });


    sock.on('close', function () {
        // console.log('connection from %s closed', remoteAddress);

    });


    sock.on('error', function (err) {
        //console.log('Connection %s error: %s', remoteAddress, err.message);
        api_log('Connection Error: for remoteAddress:\t' + remoteAddress + '\t'+  err.message);

    });

};


async function initial_tests() {
    

    let test_crypter = new streamcipher.StreamCrypt("efdc45220d9bae");
    
    
    console.log("========TEST0 crypter:");
    console.log("Decrypt(Encrypt(enc_abc123de%$!_test)): " + test_crypter.decString(test_crypter.encString('enc_abc123de%$!_test')));
    console.log("========TEST0 end");

    api_log('TEST ENDING');

}




const tcp_server = net.createServer(onClientConnected);
tcp_server.listen(TCP_PORT, HOST_ADDR, function () {  //listen, blocking
    console.log('tcp_server listening on %j', tcp_server.address());
});

