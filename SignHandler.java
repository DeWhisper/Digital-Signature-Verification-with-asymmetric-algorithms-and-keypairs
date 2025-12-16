import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.ObjectInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
/*
 * Class for signing files with private key  
 * Usage: java SignHandler <dataFile> <privateKey> <signatureFile>
 */
public class SignHandler {
    /**
     * Main Method for signing
     * @param args datafile, privatekeyfile and output signature file
     */
    public static void main(String[] args) {
        // Checking for valid amounts
        if(args.length != 3) {
            System.out.println("Error: expected 3 arguments.");
            System.out.println("Usage: java SignHandler <dataFile> <privateKey> <signatureFile>");
            System.exit(1);
            return;
        }
        // arguments to strings
        String dataFile = args[0];
        String privateKeyFile = args[1];
        String signatureFile = args[2];

        // Checking for blank args, that required files exist, and that outputfile (signature file) doesn't exist
        if(dataFile.isBlank() || privateKeyFile.isBlank() || signatureFile.isBlank()) {
            System.out.println("Error: Filenames cannot be blank.");
            System.out.println("Usage: java SignHandler <dataFile> <privateKey> <signatureFile>");
            System.exit(1);
            return;
        } else if(!new File(dataFile).exists() || !new File(privateKeyFile).exists()) {
            System.out.println("Error: Data or privateKey does not exist.");
            System.exit(1);
            return;
        } else if(new File(signatureFile).exists()) {
            System.out.println("Error: Signature file already exists.");
            System.exit(1);
            return;
        }
        try {
            // Reads privateKey of bytes from file
            byte[] privateKeyBytes;
            try(ObjectInputStream keyIn = new ObjectInputStream(new FileInputStream(privateKeyFile))){
                privateKeyBytes = (byte[]) keyIn.readObject();
            }

            // Reconstructs private key
            PKCS8EncodedKeySpec privateSpec = new PKCS8EncodedKeySpec(privateKeyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("DSA");
            PrivateKey privateKey = keyFactory.generatePrivate(privateSpec);
            
            // Gets contents of data
            Path path = new File(dataFile).toPath();
            byte[] data = Files.readAllBytes(path);

            // Generates signing for data with private key, and outputs to byte array
            Signature signer = Signature.getInstance("SHA256withDSA"); 
            signer.initSign(privateKey);
            signer.update(data);
            byte[] signature = signer.sign();

            // Outputs signing to file
            try(FileOutputStream sigOut = new FileOutputStream(signatureFile)){
                sigOut.write(signature);
            }

            System.out.println("Data signed successfully. Signature saved to " + signatureFile);

        } catch (Exception e) {
            System.out.println("Error signing data: " + e.getMessage());
            System.exit(1);
        }
    }
}
