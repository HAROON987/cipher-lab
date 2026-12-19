import java.util.Scanner;

public class VernamCipher {

    public static String encrypt(String text, String key) {

        String result = "";
        int j = 0;

        for (int i = 0; i < text.length(); i++) {

            char ch = Character.toUpperCase(text.charAt(i));

            if (ch >= 'A' && ch <= 'Z') {

                int p = ch - 'A';
                int k = Character.toUpperCase(key.charAt(j)) - 'A';

                int c = (p + k) % 26;

                result += (char)(c + 'A');

                j++;
            } else {
                result += ch;
            }
        }

        return result;
    }

    public static String decrypt(String text, String key) {

        String result = "";
        int j = 0;

        for (int i = 0; i < text.length(); i++) {

            char ch = Character.toUpperCase(text.charAt(i));

            if (ch >= 'A' && ch <= 'Z') {

                int c = ch - 'A';
                int k = Character.toUpperCase(key.charAt(j)) - 'A';

                int p = (c - k + 26) % 26;

                result += (char)(p + 'A');

                j++;
            } else {
                result += ch;
            }
        }

        return result;
    }

    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);

        System.out.println("===== VERNAM CIPHER =====");

        System.out.println("1. Encryption");
        System.out.println("2. Decryption");

        System.out.print("Enter your choice: ");
        int choice = sc.nextInt();
        sc.nextLine();

        System.out.print("Enter your message: ");
        String message = sc.nextLine();

        System.out.print("Enter secret key: ");
        String key = sc.nextLine();

        int count = 0;

        for (int i = 0; i < message.length(); i++) {
            if (Character.isLetter(message.charAt(i))) {
                count++;
            }
        }

        if (key.length() != count) {
            System.out.println("Error: Key length must match message letters.");
        } 
        else {

            boolean valid = true;

            for (int i = 0; i < key.length(); i++) {
                if (!Character.isLetter(key.charAt(i))) {
                    valid = false;
                    break;
                }
            }

            if (!valid) {
                System.out.println("Error: Key must contain letters only.");
            }
            else if (choice == 1) {

                String encrypted = encrypt(message, key);

                System.out.println("Encrypted Message: " + encrypted);
            }
            else if (choice == 2) {

                String decrypted = decrypt(message, key);

                System.out.println("Decrypted Message: " + decrypted);
            }
            else {
                System.out.println("Invalid choice!");
            }
        }

        sc.close();
    }
}