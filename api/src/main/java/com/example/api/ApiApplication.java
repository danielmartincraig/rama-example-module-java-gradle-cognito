package com.example.api;

import java.io.IOException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

import com.rpl.rama.RamaClusterManager;
import com.rpl.rama.test.InProcessCluster;
import com.rpl.rama.test.LaunchConfig;
import com.example.modules.Core;
import com.example.serialization.ApiSerialization;

@SpringBootApplication
public class ApiApplication {

	private static final Logger log = LoggerFactory.getLogger(ApiApplication.class);

	public static void main(String[] args) throws Exception {
		log.info("ApiApplication starting with args: {}", Arrays.asList(args));

        // init cluster manager
        if(args.length > 0) {
          ApiController.manager = new ApiManager(RamaClusterManager.openInternal(Map.of(
            "conductor.host", args[0],
            "custom.serializations", Arrays.asList("com.example.serialization.ApiSerialization")
          )));
        } else initIPC();
		SpringApplication.run(ApiApplication.class, args);
	}

	public static InProcessCluster initIPC() throws NoSuchAlgorithmException, IOException, NoSuchProviderException {
		List<Class> sers = new ArrayList<>();
		sers.add(ApiSerialization.class);
		InProcessCluster ipc = InProcessCluster.create(sers);

		Core coreModule = new Core();
		ipc.launchModule(coreModule, new LaunchConfig(1, 1));

		return ipc;
	}

}
