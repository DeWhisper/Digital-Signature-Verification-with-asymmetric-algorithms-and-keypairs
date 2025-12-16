import java.io.File;
import java.io.FileInputStream;
import java.io.ObjectInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
/**
 * Class for verifying digital signature
 */
public class VerifyHandler {
    /**
     * Main method for signature verification
     * @param args signed data, public key and signaturefile
     */
    public static void main(String[] args) {
        // Checking for valid amounts of arguments
        if(args.length != 3){
            System.out.println("Error: expected 3 arguments.");
            System.out.println("Usage: java VerifyHandler <dataFile> <publicKey> <signatureFile>");
            System.exit(1);
        } 

        // Args to strings
        String dataFile = args[0];
        String publicKeyFile = args[1];
        String signatureFile = args[2];

        // Checking for blank, or non-existing args files
        if(dataFile.isBlank() || publicKeyFile.isBlank() || signatureFile.isBlank()) {
            System.out.println("Error: Filenames cannot be blank.");
            System.out.println("Usage: java VerifyHandler <dataFile> <publicKey> <signatureFile>");
            System.exit(1);
        } else if(!new File(dataFile).exists() || !new File(publicKeyFile).exists() || !new File(signatureFile).exists()) {
            System.out.println("Error: One or more input files do not exist.");
            System.exit(1);
        }
        try {
            // Reading 'publicKey' bytes from file
            byte[] publicKeyBytes;
            try (ObjectInputStream keyIn = new ObjectInputStream(new FileInputStream(publicKeyFile))) {
                publicKeyBytes = (byte[]) keyIn.readObject();
            }

            // Reconstructing publicKey from bytes
            X509EncodedKeySpec publicSpec = new X509EncodedKeySpec(publicKeyBytes);
            KeyFactory factory = KeyFactory.getInstance("DSA");
            PublicKey publicKey = factory.generatePublic(publicSpec);

            // Get contents of data and signature files
            byte[] data = Files.readAllBytes(Path.of(dataFile));

            byte[] signatureBytes = Files.readAllBytes(Path.of(signatureFile)); 

            // Verifying signature to data
            Signature verifier = Signature.getInstance("SHA256withDSA");
            verifier.initVerify(publicKey);
            verifier.update(data);

            boolean isValid = verifier.verify(signatureBytes);

            // If 'isValid' true, then signature is valid, otherwise it's not valid
            if(isValid){
                System.out.println("==============================");
                System.out.println("SIGNATURE VERIFIED: VALID");
            }else{
                System.out.println("==============================");
                System.out.println("SIGNATURE VERIFIED: INVALID");
            } 

        } catch (Exception e) {
            System.out.println("Error verifying signature: " + e.getMessage());
            System.exit(1);
        }
    }
}
