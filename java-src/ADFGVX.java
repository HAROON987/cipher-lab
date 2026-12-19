import java.util.*;

public class ADFGVX {

    static char[][] matrix = {
        {'A','B','C','D','E','F'},
        {'G','H','I','J','K','L'},
        {'M','N','O','P','Q','R'},
        {'S','T','U','V','W','X'},
        {'Y','Z','0','1','2','3'},
        {'4','5','6','7','8','9'}
    };

    static char[] labels = {'A','D','F','G','V','X'};

    // Convert plaintext into ADFGVX pairs
    static String substitution(String text) {
        String result = "";

        for (char ch : text.toCharArray()) {
            for (int r = 0; r < 6; r++) {
                for (int c = 0; c < 6; c++) {

                    if (matrix[r][c] == ch) {
                        result += labels[r];
                        result += labels[c];
                    }
                }
            }
        }
        return result;
    }

    // Convert ADFGVX pairs back into plaintext
    static String reverseSubstitution(String text) {
        String result = "";

        for (int i = 0; i < text.length(); i += 2) {

            int r = -1, c = -1;

            for (int j = 0; j < 6; j++) {
                if (labels[j] == text.charAt(i))
                    r = j;

                if (labels[j] == text.charAt(i + 1))
                    c = j;
            }

            result += matrix[r][c];
        }
        return result;
    }

    // Encryption using columnar transposition
    static String encrypt(String text, String key) {

        String coded = substitution(text);

        int cols = key.length();
        int rows = (coded.length() + cols - 1) / cols;

        char[][] table = new char[rows][cols];

        int k = 0;

        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) {

                if (k < coded.length()) {
                    table[r][c] = coded.charAt(k++);
                }
            }
        }

        Integer[] order = new Integer[cols];

        for (int i = 0; i < cols; i++)
            order[i] = i;

        Arrays.sort(order,
            (a, b) -> Character.compare(
                key.charAt(a), key.charAt(b)));

        String result = "";

        for (int col : order) {
            for (int r = 0; r < rows; r++) {
                if (table[r][col] != '\0')
                    result += table[r][col];
            }
        }

        return result;
    }

    // Decryption
    static String decrypt(String cipher, String key) {

        int cols = key.length();
        int rows = (cipher.length() + cols - 1) / cols;
        int extra = cipher.length() % cols;

        Integer[] order = new Integer[cols];

        for (int i = 0; i < cols; i++)
            order[i] = i;

        Arrays.sort(order,
            (a, b) -> Character.compare(
                key.charAt(a), key.charAt(b)));

        char[][] table = new char[rows][cols];

        int k = 0;

        for (int col : order) {

            int length = rows - 1;

            if (extra == 0 || col < extra)
                length = rows;

            for (int r = 0; r < length; r++) {
                table[r][col] = cipher.charAt(k++);
            }
        }

        String coded = "";

        for (int r = 0; r < rows; r++) {
            for (int c = 0; c < cols; c++) {

                if (table[r][c] != '\0')
                    coded += table[r][c];
            }
        }

        return reverseSubstitution(coded);
    }

    public static void main(String[] args) {

        Scanner sc = new Scanner(System.in);

        System.out.print("Enter Plaintext: ");
        String text = sc.nextLine().toUpperCase()
                        .replaceAll("\\s+", "");

        System.out.print("Enter Key: ");
        String key = sc.nextLine().toUpperCase();

        String encrypted = encrypt(text, key);
        String decrypted = decrypt(encrypted, key);

        System.out.println("Encrypted Text: " + encrypted);
        System.out.println("Decrypted Text: " + decrypted);

        sc.close();
    }
}