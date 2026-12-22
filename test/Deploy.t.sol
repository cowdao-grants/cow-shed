// SPDX-License-Identifier: GPL-3.0-or-later
pragma solidity ^0.8.25;

import {Test, Vm} from "forge-std/Test.sol";

import {DeployScript, SALT} from "script/Deploy.s.sol";
import {COWShed, COWShedFactory} from "src/COWShedFactory.sol";
import {COWShedWithMerkleSigner} from "src/COWShedWithMerkleSigner.sol";

contract DeployTest is Test {
    DeployScript script;

    function setUp() external {
        script = new DeployScript();
    }

    function testUsesCreate2() external {
        address expectedCowShedAddress = vm.computeCreate2Address(SALT, keccak256(type(COWShed).creationCode));
        address expectedFactoryAddress =
            vm.computeCreate2Address(SALT, keccak256(factoryCreationCode(expectedCowShedAddress)));

        DeployScript.Deployment memory deployment = script.deploy();

        assertEq(address(deployment.cowShed), expectedCowShedAddress);
        assertEq(address(deployment.factory), expectedFactoryAddress);
    }

    function testMatchesOfficialAddresses() external {
        // These addresses are expected to change only if the contract code
        // changes.
        address officialCowShedAddress = 0xF0D586aB0017fDfE2ACf4AB008B3Ddb2CF50bB09;
        address officialFactoryAddress = 0x0a654985c5856Ab562237286f36d55c0FF637213;
        address officialCowShedForComposableCoWAddress = 0xF0D400089d5b9fACA64E3422AD6614546587cfFB;
        address officialFactoryForComposableCoWAddress = 0x221c28Ec177CF7da6f837DfD0052Ba8F265Fb4CA;
        address officialCowShedWithMerkleSignerAddress = 0x4bA444FF1F35B671C8e5FFD0153E7e9a163B3A47;
        address officialFactoryWithMerkleSignerAddress = 0x50b2E8bf85521C1f041461C5F58DcB84E8AcCEE4;

        DeployScript.Deployment memory deployment = script.deploy();

        assertEq(address(deployment.cowShed), officialCowShedAddress, "incorrect deployment address for COWShed");
        assertEq(address(deployment.factory), officialFactoryAddress, "incorrect deployment address for COWShedFactory");
        assertEq(
            address(deployment.cowShedForComposableCoW),
            officialCowShedForComposableCoWAddress,
            "incorrect deployment address for COWShedForComposableCoW"
        );
        assertEq(
            address(deployment.factoryForComposableCoW),
            officialFactoryForComposableCoWAddress,
            "incorrect deployment address for COWShedFactory for ComposableCoW"
        );
        assertEq(
            address(deployment.cowShedWithMerkleSigner),
            officialCowShedWithMerkleSignerAddress,
            "incorrect deployment address for COWShedWithMerkleSigner"
        );
        assertEq(
            address(deployment.factoryWithMerkleSigner),
            officialFactoryWithMerkleSignerAddress,
            "incorrect deployment address for COWShedFactory for the merkle signer"
        );
    }

    /// @dev Most releases change only part of the code, leaving a chain with contracts that
    /// must be reused rather than deployed again.
    function testReusesAlreadyDeployedContracts() external {
        DeployScript.Deployment memory first = script.deploy();
        DeployScript.Deployment memory second = script.deploy();

        assertEq(address(second.cowShed), address(first.cowShed));
        assertEq(address(second.cowShedForComposableCoW), address(first.cowShedForComposableCoW));
        assertEq(address(second.factory), address(first.factory));
        assertEq(address(second.factoryForComposableCoW), address(first.factoryForComposableCoW));
        assertEq(address(second.cowShedWithMerkleSigner), address(first.cowShedWithMerkleSigner));
        assertEq(address(second.factoryWithMerkleSigner), address(first.factoryWithMerkleSigner));
    }

    /// @dev The case that motivates the check: only the factories are new.
    function testDeploysFactoriesOntoExistingImplementations() external {
        address expectedCowShedAddress = vm.computeCreate2Address(SALT, keccak256(type(COWShed).creationCode));
        vm.etch(expectedCowShedAddress, address(new COWShed()).code);

        DeployScript.Deployment memory deployment = script.deploy();

        assertEq(address(deployment.cowShed), expectedCowShedAddress);
        assertEq(
            address(deployment.factory),
            vm.computeCreate2Address(SALT, keccak256(factoryCreationCode(expectedCowShedAddress)))
        );
        assertGt(address(deployment.factory).code.length, 0, "factory was not deployed");
        assertEq(deployment.factory.implementation(), expectedCowShedAddress);
    }

    /// @dev A chain that already has the earlier contracts must still get the merkle signer ones.
    function testDeploysMerkleSignerOntoExistingContracts() external {
        address expectedCowShedAddress = vm.computeCreate2Address(SALT, keccak256(type(COWShed).creationCode));
        address expectedFactoryAddress =
            vm.computeCreate2Address(SALT, keccak256(factoryCreationCode(expectedCowShedAddress)));
        vm.etch(expectedCowShedAddress, address(new COWShed()).code);
        vm.etch(expectedFactoryAddress, address(new COWShedFactory(expectedCowShedAddress)).code);

        DeployScript.Deployment memory deployment = script.deploy();

        assertEq(address(deployment.cowShed), expectedCowShedAddress);
        assertEq(address(deployment.factory), expectedFactoryAddress);

        address expectedMerkleShedAddress =
            vm.computeCreate2Address(SALT, keccak256(type(COWShedWithMerkleSigner).creationCode));
        assertEq(address(deployment.cowShedWithMerkleSigner), expectedMerkleShedAddress);
        assertGt(expectedMerkleShedAddress.code.length, 0, "merkle signer shed was not deployed");
        assertEq(
            address(deployment.factoryWithMerkleSigner),
            vm.computeCreate2Address(SALT, keccak256(factoryCreationCode(expectedMerkleShedAddress)))
        );
        assertGt(address(deployment.factoryWithMerkleSigner).code.length, 0, "merkle signer factory was not deployed");
        assertEq(deployment.factoryWithMerkleSigner.implementation(), expectedMerkleShedAddress);
    }

    function factoryCreationCode(address cowShed) internal pure returns (bytes memory) {
        return abi.encodePacked(type(COWShedFactory).creationCode, abi.encode(cowShed));
    }
}
