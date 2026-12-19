import java.security.SecureRandom;
import java.util.*;
public class chacha20{
    static void quarterRound(int state[],int a, int b, int c, int d){
        state[a]+=state[b];
        state[d]^=state[a];
        state[d] = Integer.rotateLeft(state[d],16);
        state[c]+=state[d];
        state[b]^=state[c];
        state[b] = Integer.rotateLeft(state[b],12);
        state[a]+=state[b];
        state[d]^=state[a];
        state[d] = Integer.rotateLeft(state[d],8);
        state[c]+=state[d];
        state[b]^=state[c];
        state[b] = Integer.rotateLeft(state[b],7);
    }
    static void columnRound(int state[]){
        quarterRound(state, 0, 4, 8, 12);
        quarterRound(state, 1, 5, 9, 13);
        quarterRound(state, 2, 6, 10, 14);
        quarterRound(state, 3, 7, 11, 15);
    }
    static void diagonalRound(int state[]){
        quarterRound(state, 0, 5, 10, 15);
        quarterRound(state, 1, 6, 11, 12);
        quarterRound(state, 2, 7, 8, 13);
        quarterRound(state, 3, 4, 9, 14);
    }
    static void doubleRound(int state[]){
        columnRound(state);
        diagonalRound(state);
    }
    static byte[] generateKeystream(byte key[], byte nonce[], int counter){
        int state[] = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        int keywords[] = new int[8];
        for(int i = 0; i < 8;i++){
            int word = (key[4*i] & 0xFF) 
                    | ((key[4*i+1] & 0xFF)<<8)
                    | ((key[4*i+2] & 0xFF)<<16)
                    | ((key[4*i+3] & 0xFF)<<24);
            keywords[i] = word;
        }
        for(int i = 0; i<8; i++){
            state[i+4] = keywords[i];
        }
        state[12] = counter;
        int nonceWords[] = new int[3];
        for(int i = 0; i<3; i++){
            int word = (nonce[4*i] & 0xFF) 
                    | ((nonce[4*i+1] & 0xFF)<<8)
                    | ((nonce[4*i+2] & 0xFF)<<16)
                    | ((nonce[4*i+3] & 0xFF)<<24);
            nonceWords[i] = word;
        }
        for(int i=0; i<3;i++){
            state[i+13] = nonceWords[i];
        }
        int originalState[] = state.clone();
        for(int i = 0;i<10;i++){
            doubleRound(state);
        }
        for(int i = 0; i<16;i++){
            state[i]+=originalState[i];
        }
        byte keystream[] = new byte[64];
        for(int i = 0; i<16 ;i++){
            int word = state[i];
            keystream[4*i] = (byte)(word);
            keystream[4*i+1] = (byte)(word>>>8);
            keystream[4*i+2] = (byte)(word>>>16);
            keystream[4*i+3] = (byte)(word>>>24);
        }
        return keystream;
    }
    static byte[] encrypt(byte plainttext[], byte key[], byte nonce[]){
        byte ciphertext[] = new byte[plainttext.length];
        int totalBlocks = (plainttext.length + 63) /64;
        for(int block = 0; block<totalBlocks;block++){
            byte keystream[] = generateKeystream(key, nonce, block);
            int start = block *64;
            int end = Math.min(start+64,plainttext.length);
            for(int i = start; i<end;i++){
                ciphertext[i] = (byte)(plainttext[i]^keystream[i-start]);
            }
        }

        return ciphertext;
    }
    static byte[] decrypt(byte ciphertext[], byte key[], byte nonce[]){
        byte decrypted[] = new byte[ciphertext.length];
        int totalBlocks = (ciphertext.length+63)/64;
        for(int block = 0; block<totalBlocks;block++){
            byte keystream[] = generateKeystream(key, nonce, block);
            int start = block * 64;
            int end = Math.min(start+64, ciphertext.length);
            for(int i = start;i<end;i++){
                decrypted[i] = (byte)(ciphertext[i]^keystream[i-start]);
            }
        }
        return decrypted;
    }
    static byte[] hexToBytes(String hex){
        if(hex.length()%2 != 0){
            System.out.println("Invalid HEX length!");
            return new byte[0];
        }
        byte data[] = new byte[hex.length()/2];
        for(int i = 0;i < hex.length();i+=2){
            String part = hex.substring(i, i+2);
            int number = Integer.parseInt(part, 16);
            data[i/2] = (byte) number;
        }
        return data;
    }
    static String bytesToHex(byte data[]){
        String result = "";
        for(int i=0; i<data.length;i++){
            result = result +String.format("%02X", data[i] &0xFF);
        }
        return result;
    }
    public static void main(String[] args) {
        Scanner sc = new Scanner(System.in);
        System.out.println("1. Encrypt Message");
        System.out.println("2. Decrypt Message");
        System.out.print("Enter your choice: ");
        int choice = sc.nextInt();
        sc.nextLine();
        if(choice == 1){
            System.out.print("Enter your message: ");
            String message = sc.nextLine();
            System.out.println("1. Generate Random Key");
            System.out.println("2. Enter Your Own Key");
            System.out.print("Choose key option: ");
            int keyChoice = sc.nextInt();
            sc.nextLine();
            byte key[] = new byte[32];
            if (keyChoice == 1) {
                SecureRandom random = new SecureRandom();
                random.nextBytes(key);
                System.out.println("Random Key: " + bytesToHex(key));
            } else if(keyChoice == 2){
                    System.out.print("Enter your 64-character HEX key: ");
                    String keyHex = sc.nextLine();
                    key = hexToBytes(keyHex);
                    if(key.length != 32){
                    System.out.println("Invalid Key! Key must be 32 bytes.");
                    return;
                    }
            } else {
                    System.out.println("Invalid choice!");
                    return;
            }
        byte nonce[] = new byte[12];
        SecureRandom random = new SecureRandom();
        random.nextBytes(nonce);
        byte plainttext[] = message.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte ciphertext[] = encrypt(plainttext, key, nonce);

       String encryptedHex = bytesToHex(ciphertext);
       System.out.println("Nonce: " + bytesToHex(nonce));
       System.out.println("Encrypted Hex: " + encryptedHex);
        } else if(choice == 2){
            System.out.print("Enter encrypted Hex:");
            String encryptedHex = sc.nextLine();
            System.out.print("Enter your 64-character HEX key: ");
                    String keyHex = sc.nextLine();
                    byte key[] = hexToBytes(keyHex);
                    if(key.length != 32){
                    System.out.println("Invalid Key! Key must be 32 bytes.");
                    return;
                    }
        System.out.print("Enter 12-byte nonce in Hex: ");
        String nonceHex = sc.nextLine();
        byte nonce[] = hexToBytes(nonceHex);
        if(nonce.length!=12){
            System.out.println("Nonce must be exactly 12 bytes!");
            return;
        }
        byte encryptedBytes[] = hexToBytes(encryptedHex);
        byte decrypted[] = decrypt(encryptedBytes,key, nonce);
        
        System.out.print("\nDecrypted Message:" + new String(decrypted, java.nio.charset.StandardCharsets.UTF_8));
        } else{
            System.out.println("Invalid choice!");
        }
    }
}